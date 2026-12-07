"""A decoder can end one record's claim as a terminal UNKNOWN, and so can an unmet configuration condition."""
import json
from dataclasses import replace
from pathlib import Path

import pytest
from ansible_collections.converg.verify.plugins.plugin_utils import (
    artifact,
    bindings,
    categories,
    deciding,
    engine,
    obligations,
    observing,
    packs,
    planning,
    spool,
    verdict,
)
from ansible_collections.converg.verify.plugins.plugin_utils import contract as c
from ansible_collections.converg.verify.plugins.plugin_utils.categories import bgp
from ansible_collections.converg.verify.plugins.plugin_utils.packs import interface_blocks as ib
from ansible_collections.converg.verify.plugins.plugin_utils.records import Obligation
from derived_gate import probe_task
from test_observing import Clock
from test_seal_logic import HOSTVARS

IOS = 'cisco.ios.ios'
CELL = c.Cell()
SUBJECT = c.SubjectKey('ios-01', CELL, 'GigabitEthernet3')
RAW = (Path(__file__).parent / 'fixtures' / 'ios_interfaces_section_pi9.txt').read_text()
TEXT = 'the probe cannot see this value; set it before the change'
FIELDS = (c.FactField('key', c.Role.KEY, lambda v: isinstance(v, str) and bool(v)),
          c.FactField('present', c.Role.CONFIG, lambda v: v is True),
          c.FactField('kind', c.Role.CONFIG, values={'a', 'b'}, optional=True),
          c.FactField('phase', c.Role.STATE, values={'a', 'b'}, optional=True),
          c.FactField('value', c.Role.STATE, lambda v: isinstance(v, bool), optional=True))


@pytest.fixture(autouse=True)
def clean_spool():
    spool.close_run()
    spool.clear_capture_failure()
    yield
    spool.close_run()
    spool.clear_capture_failure()


def record(values=None, *, unreadable=(), terminal=(), text=None):
    values = {'key': SUBJECT.key, 'present': True, **(values or {})}
    reasons = {name: 'field_unreadable' for name in unreadable}
    return c.FactRecord(SUBJECT, FIELDS, values, frozenset(unreadable), reasons,
                        {name: text for name in unreadable} if text else {}, terminal=frozenset(terminal))


def observe(monkeypatch, tmp_path, fact, expected):
    """Seal one temporal probe claim, observe it on a stepped clock, decide and write the evidence."""
    def decode(device, values, cell, *, unreadable):
        return c.FamilyFacts((fact,))

    def rows(item):
        return (c.Row(item.subject, 'value', expected, c.Polarity.ASSERTED, 'stable', 'points', 'probe / value',
                      'CONVERGENCE_TIMEOUT', 'value is not true yet', missing_code='CONVERGENCE_TIMEOUT'),)

    category = replace(bgp.CATEGORY, name='lag', cells=(), fields=FIELDS, decode=decode, rows=rows,
                       key_domain=FIELDS[0].domain, describe=lambda cell: 'probe records',
                       kinds=(c.ClaimKind('lag.probe', (ib.PLATFORM_INTERFACES,), True),),
                       preservation=c.PreservationSpec(c.Health('present', c.Equals(True)), None,
                                                       lambda cell, count=None: 'probe records present'))
    binding = c.Binding('lag', IOS, (c.Read('lag.summary', CELL, 'show membership', lambda raw: {}, True,
                                            schema=lambda value: None, enumerates=True),), (), {})
    monkeypatch.setitem(categories.REGISTRY, 'lag', category)
    monkeypatch.setitem(bindings.REGISTRY, ('lag', IOS), binding)
    item = Obligation('0000000000000001', 'ios-01', 'lag.probe', SUBJECT.key, cell=CELL, category='lag')
    monkeypatch.setattr(obligations, 'derive', lambda intents: [replace(item, rows=rows(item))])
    policy = planning.SamplingPolicy(initial_delay=0, interval=5, deadline=60, required_samples=3)
    plan = planning.build_plan([probe_task(monkeypatch, 'ios-01', IOS)], HOSTVARS,
                               sampling_policy=policy, preservation_enabled=False)
    plan.run_id, plan.observation_started_at = 'terminal-record', 0
    assert not plan.problems, plan.problems
    clock = Clock()
    observed, _count = observing.observe_device(
        'ios-01', packs.for_platform(IOS), [ob.to_dict() for ob in plan.obligations], lambda command, timeout: RAW,
        reads=plan.reads, policy=plan.sampling_policy, started_at=0, now=clock.now, sleep=clock.sleep)
    sealed = {**plan.to_dict(), 'digest': plan.digest()}
    fragments = [{'device': 'ios-01', 'plan_digest': plan.digest(), 'observations': [o.to_dict() for o in observed]}]
    result = deciding.reconcile(sealed, fragments)
    body, _ = deciding.build_body_and_counts(sealed, fragments)
    written = artifact.write(tmp_path / 'written', sealed['run_id'], result, body, {})
    assert artifact.recomputed_result(result, body)['status'] == result.status
    evidence = json.loads(written.path.read_text())
    detail = ' | '.join(finding['detail'] for finding in evidence['findings'])
    return result, max(len(o.rounds) for o in observed), detail


def test_a_terminal_name_must_be_unreadable():
    with pytest.raises(ValueError, match='terminal'):
        record({'value': True}, terminal=('value',))
    with pytest.raises(ValueError, match='terminal'):
        c.FactRecord(SUBJECT, FIELDS, {'key': SUBJECT.key, 'present': True}, frozenset({'value'}),
                     terminal=frozenset({'value', 'phase'}))
    assert record(unreadable=('value',), terminal=('value',)).terminal == frozenset({'value'})


@pytest.mark.parametrize('terminal', [True, False])
def test_an_unreadable_field_carries_its_terminal_flag(terminal):
    fact = record(unreadable=('value',), terminal=('value',) if terminal else ())
    row = c.Row(SUBJECT, 'value', c.Equals(True), c.Polarity.ASSERTED, 'stable', 'points', 'probe / value')
    outcome = engine.evaluate_row(row, fact)
    assert (outcome.status, outcome.reason, outcome.terminal) == (c.RowStatus.UNKNOWN, 'field_unreadable', terminal)
    value = engine._field_value(fact, 'value')
    assert (value.status, value.reason, value.terminal) == (c.RowStatus.UNKNOWN, 'field_unreadable', terminal)


def test_a_terminal_unreadable_record_ends_the_claim_after_one_round(monkeypatch, tmp_path):
    fact = record(unreadable=('value',), terminal=('value',), text=TEXT)
    result, rounds, detail = observe(monkeypatch, tmp_path, fact, c.Equals(True))
    assert rounds == 1
    assert result.status == 'FAIL' and result.codes == ['EVIDENCE_UNAVAILABLE'], result.summary
    # The decoder's sentence prints once in the finding, then the terminal note.
    assert detail.count(TEXT) == 1 and detail.endswith(verdict.UNCHANGEABLE), detail


def test_the_same_record_without_terminal_samples_to_the_deadline(monkeypatch, tmp_path):
    fact = record(unreadable=('value',), text=TEXT)
    result, rounds, detail = observe(monkeypatch, tmp_path, fact, c.Equals(True))
    assert rounds > 1 and result.codes == ['EVIDENCE_UNAVAILABLE'], (rounds, result.summary)
    assert detail.count(TEXT) == 1 and verdict.UNCHANGEABLE not in detail


CONDITION = c.Conditional(((c.FieldIn('kind', frozenset({'a'})), c.Equals(True)),))


def test_an_unmet_configuration_condition_is_terminal_and_names_the_observed_value(monkeypatch, tmp_path):
    result, rounds, detail = observe(monkeypatch, tmp_path, record({'kind': 'b', 'value': True}), CONDITION)
    assert rounds == 1
    assert result.status == 'FAIL' and result.codes == ['EVIDENCE_UNAVAILABLE'], result.summary
    assert 'GigabitEthernet3 / value: condition_unmet (kind: b)' in detail and detail.endswith(verdict.UNCHANGEABLE)


def test_a_met_configuration_condition_is_judged(monkeypatch, tmp_path):
    result, rounds, _detail = observe(monkeypatch, tmp_path, record({'kind': 'a', 'value': True}), CONDITION)
    assert result.status == 'PASS' and rounds == 3, result.summary


@pytest.mark.parametrize('values,expected', [
    # A state condition can still change: not terminal.
    ({'phase': 'b', 'value': True}, c.Conditional(((c.FieldIn('phase', frozenset({'a'})), c.Equals(True)),))),
    # A condition field the record does not carry is not an observed configuration value.
    ({'value': True}, CONDITION),
])
def test_a_condition_that_could_change_keeps_sampling(monkeypatch, tmp_path, values, expected):
    result, rounds, detail = observe(monkeypatch, tmp_path, record(values), expected)
    assert rounds > 1 and 'EVIDENCE_UNAVAILABLE' in result.codes, (rounds, result.summary)
    assert verdict.UNCHANGEABLE not in detail


def test_the_condition_detail_lists_every_configuration_field():
    expected = c.Conditional(((c.FieldIn('kind', frozenset({'a'})), c.Equals(True)),
                              (c.FieldIn('present', frozenset({False})), c.Equals(False))))
    outcome = engine.evaluate_expectation(expected, True, record({'kind': 'b'}))
    assert (outcome.reason, outcome.detail, outcome.terminal) == ('condition_unmet', 'kind: b, present: True', True)
    assert engine.evaluate_expectation(expected, True, None).terminal is False
