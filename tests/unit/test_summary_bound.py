"""The summary keeps its verdict code and a bounded, counted scope at any domain count."""
import re
from dataclasses import replace
from types import SimpleNamespace

import pytest
from ansible_collections.converg.verify.plugins.plugin_utils import (
    bindings,
    categories,
    preservation,
    verdict,
)
from ansible_collections.converg.verify.plugins.plugin_utils import (
    contract as c,
)
from ansible_collections.converg.verify.plugins.plugin_utils.packs import eos, ios
from read_fixtures import preservation_evaluate
from test_contract import declaration

CELLS = tuple(c.Cell.from_dict({'partition': name}) for name in ('one', 'two', 'three'))
MARKER = re.compile(r'; and (\d+) more scope clauses? \(see scope\.preservation\)')
CODE = 'STATE_MISMATCH: ios-01 neighbor 10.100.0.2 / state: expected Established'


def register(monkeypatch, count):
    """Register synthetic categories, each declaring three cells on both platforms."""
    base = declaration()
    for number in range(count):
        name = f'synthetic{number:02d}'
        category = replace(base, name=name, preservation=c.PreservationSpec(
            c.Health('healthy', c.Equals(True)), None,
            lambda cell, count=None, name=name: (
                f"{name} subjects outside intent in partition {cell.to_dict()['partition']}")))
        monkeypatch.setitem(categories.REGISTRY, name, category)
        for platform in (eos.PLATFORM.platform, ios.PLATFORM.platform):
            reads = tuple(c.Read(f'{name}.subjects', cell, 'show probe', lambda raw: {}, True, enumerates=True)
                          for cell in CELLS)
            monkeypatch.setitem(bindings.REGISTRY, (name, platform), c.Binding(name, platform, reads, (), {}))


def report_for(monkeypatch, count):
    register(monkeypatch, count)
    context = {'enabled': True, 'started_monotonic': 10.0, 'excluded': {}}
    return preservation_evaluate(context, ['ios-01'], [], [])


def elided(summary):
    match = MARKER.search(summary)
    return int(match.group(1)) if match else 0


def test_twenty_categories_keep_the_code_and_name_the_elision(monkeypatch):
    result = report_for(monkeypatch, 20)
    decision = verdict.Verdict('FAIL', CODE + '; observed state: Idle', codes=['STATE_MISMATCH'],
                               preservation=result)
    full = decision.scope['preservation']
    # Grouping: each synthetic reason appears once, with its cell count.
    for number in range(20):
        assert full.count(f'synthetic{number:02d} subjects') == 1
        assert f'synthetic{number:02d} subjects outside intent in partition one (and 2 more cells)' in full
    assert len(full) > 1024
    assert decision.summary.startswith(CODE)
    assert len(decision.summary) <= verdict.SUMMARY_LIMIT
    count = elided(decision.summary)
    assert count > 0
    clauses = preservation.summary_clauses(result)
    assert decision.summary.endswith('; scope: ' + verdict._scope_text(
        decision.scope, decision.scope['intent']['domain'], clauses.render(count)))
    assert decision.summary.endswith('0 unclaimed tasks, 0 unclaimed leaves on 0 devices')
    # The fewest clauses give way: one fewer elision would not fit with the first clause.
    shorter = verdict._scope_text(decision.scope, decision.scope['intent']['domain'], clauses.render(count - 1))
    assert len(CODE) + len('; scope: ' + shorter) > verdict.SUMMARY_LIMIT
    verdict.validate_scope(decision.scope, decision.summary, result, 'FAIL')


def test_code_survives_a_long_preservation_scope(monkeypatch):
    result = report_for(monkeypatch, 30)
    assert len(preservation.summary_scope(result)) > 2000
    first = 'EVIDENCE_UNAVAILABLE: ' + 'x' * 200
    decision = verdict.Verdict('FAIL', first + '; ' + 'later detail ' * 80, codes=['EVIDENCE_UNAVAILABLE'],
                               preservation=result)
    assert decision.summary.startswith(first + '; scope: ')
    assert len(decision.summary) <= verdict.SUMMARY_LIMIT
    assert elided(decision.summary) > 0
    verdict.validate_scope(decision.scope, decision.summary, result, 'FAIL')


def test_verdict_detail_gives_way_before_any_scope_clause():
    result = None
    decision = verdict.Verdict('FAIL', CODE + '; ' + 'later detail ' * 80, codes=['STATE_MISMATCH'],
                               preservation=result)
    assert decision.summary.startswith(CODE + '; later detail')
    assert len(decision.summary) == verdict.SUMMARY_LIMIT
    assert elided(decision.summary) == 0
    assert decision.summary.endswith('; scope: ' + verdict.scope_text(decision.scope))
    verdict.validate_scope(decision.scope, decision.summary, result, 'FAIL')


def test_validator_recomputes_the_bounded_summary():
    decision = verdict.Verdict('FAIL', 'INTEGRITY_FAILED: no trusted plan', codes=['INTEGRITY_FAILED'])
    verdict.validate_scope(decision.scope, decision.summary, None, 'FAIL')
    suffix = decision.summary[decision.summary.index('; scope: '):]
    overlong = 'INTEGRITY_FAILED: ' + 'x' * 1000 + suffix
    with pytest.raises(ValueError, match='summary must display the verdict scope'):
        verdict.validate_scope(decision.scope, overlong, None, 'FAIL')


def test_bound_refuses_a_scope_text_from_other_evidence():
    decision = verdict.Verdict('FAIL', 'INTEGRITY_FAILED: no trusted plan', codes=['INTEGRITY_FAILED'])
    scope = {**decision.scope, 'preservation': 'preservation disabled; not covered: deletions, other cells, other devices'}
    with pytest.raises(ValueError, match='scope differs from preservation evidence'):
        verdict.bounded_summary('INTEGRITY_FAILED: no trusted plan', scope, None)


def test_intent_domains_give_way_last(monkeypatch):
    result = report_for(monkeypatch, 30)
    domains = [{'category': f'synthetic{number:02d}', 'cell': cell.to_dict(), 'obligations': 1, 'proven': 0}
               for number in range(30) for cell in sorted(CELLS)]
    decision = verdict.Verdict('FAIL', CODE, codes=['STATE_MISMATCH'], preservation=result)
    scope = {**decision.scope, 'intent': {**decision.scope['intent'], 'domains': domains,
                                          'domain': verdict.render_domains(domains)}}
    assert len(scope['intent']['domain']) > 1024
    summary = verdict.bounded_summary(CODE, scope, result)
    assert summary.startswith(CODE + '; scope: ')
    assert len(summary) <= verdict.SUMMARY_LIMIT
    clauses = preservation.summary_clauses(result)
    assert f'and {clauses.count} more scope clauses (see scope.preservation)' in summary
    assert re.search(r'and \d+ more domains \(see scope\.intent\.domains\)', summary)
    assert summary == verdict.bounded_summary(summary.split('; scope: ', 1)[0], scope, result)


def test_phrases_group_only_when_category_and_count_match():
    first, second = SimpleNamespace(name='first'), SimpleNamespace(name='second')
    items = [(first, None, 'first in one'), (first, None, 'first in two'), (second, None, 'second in one'),
             (first, 2, '2 first in three'), (first, 3, '3 first in four'), (first, 2, '2 first in five')]
    assert preservation._grouped(items) == (
        'first in one (and 1 more cell)', 'second in one', '2 first in three (and 1 more cell)', '3 first in four')


def test_presence_only_categories_share_one_endpoint_note(monkeypatch):
    monkeypatch.setattr(preservation, 'presence_only_health', lambda category: category.name != 'bgp')
    domains = [(SimpleNamespace(name=name), None) for name in ('vrf_af', 'acl', 'vrf', 'bgp', 'acl')]
    assert preservation._endpoint_summary(domains) == (
        'acl, vrf, vrf_af make no endpoint claim because their health rule is presence only',)
    assert preservation._endpoint_summary(domains[1:2]) == (
        'acl makes no endpoint claim because its health rule is presence only',)
    assert preservation._endpoint_summary(domains[3:4]) == ()


def test_elision_drops_whole_listing_clauses_before_outcomes():
    clauses = preservation.SummaryClauses(
        (('preservation proven for ', ('p1', 'p2'), ' over the change window'),
         ('preservation evaluated for ', ('e1',), '')),
        ('note',), ' (1 vacuous)', ('o1', 'o2'))
    assert clauses.count == 6
    assert clauses.render() == (
        'preservation proven for p1; p2 over the change window; preservation evaluated for e1; note (1 vacuous); o1; o2')
    assert clauses.render(2) == (
        'preservation proven for p1; p2 over the change window; '
        'and 2 more scope clauses (see scope.preservation) (1 vacuous); o1; o2')
    assert clauses.render(3) == (
        'preservation proven for p1 over the change window; '
        'and 3 more scope clauses (see scope.preservation) (1 vacuous); o1; o2')
    assert clauses.render(5) == 'and 5 more scope clauses (see scope.preservation) (1 vacuous); o1'
    for invalid in (-1, 7, True):
        with pytest.raises(ValueError, match='invalid preservation scope elision'):
            clauses.render(invalid)
