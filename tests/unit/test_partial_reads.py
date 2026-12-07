"""Partial-read probes keep readable rows and preserve gaps through replay."""
import json
from dataclasses import replace
from pathlib import Path

import pytest
from ansible.errors import AnsibleError
from ansible_collections.converg.verify.plugins.plugin_utils import (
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
from ansible_collections.converg.verify.plugins.plugin_utils.facts import FactIndex
from ansible_collections.converg.verify.plugins.plugin_utils.packs.base import PackError
from ansible_collections.converg.verify.plugins.plugin_utils.records import Acquisition, Observation
from read_fixtures import substitute_parse
from sealed_plans import relabelled_omega
from test_deciding import action, decided_run, enforce_action
from test_fact_index import inputs, value
from test_observing import Clock

FIXTURES = Path(__file__).parent / 'fixtures'
CASES = json.loads((FIXTURES / 'partial_reads.json').read_text())


def part(case='field', **changes):
    data = {**CASES[case], **changes}
    if data['fields'] is not None:
        data['fields'] = frozenset(data['fields'])
    return c.Unreadable(**data)


def probe(monkeypatch, parts, *, omit=False, rounds=1):
    category = replace(bgp.CATEGORY, kinds=tuple(replace(kind, temporal=False, witness=None) for kind in bgp.KINDS))
    if omit:
        category = replace(category, decode=lambda device, values, cell: replace(
            bgp.decode(device, values, cell), records=()))
    monkeypatch.setitem(categories.REGISTRY, 'bgp', category)
    current = value()
    current['neighbors']['10.100.0.3'] = dict(current['neighbors']['10.100.0.2'])
    parsed = c.ParseResult(current, tuple(parts))
    declaration = replace(bindings.declared_read('cisco.ios.ios', 'bgp.summary'),
                          unreadable_reasons=frozenset({'unknown_word', 'unmodelled_kind'}))
    substitute_parse(monkeypatch, 'cisco.ios.ios', lambda raw: parsed, reads=(declaration,))
    from support.ledger import legacy_writer
    from test_seal_logic import bgp_task

    writer = legacy_writer(monkeypatch, bgp_task(1, "ios-01", "10.100.0.2", "65002", "65001"))
    sealed, fragment, plan, observed = inputs(values=[current] * rounds, writer=writer)
    # These probes exercise transient values; stored JSON is covered separately.
    for acquisition in fragment['observations'][0]['rounds']:
        acquisition['value'] = bindings.normalize('cisco.ios.ios', 'bgp.summary', 'probe')
    return sealed, fragment, plan, observed


def test_unreadable_field_never_proves(monkeypatch):
    sealed, fragment, _, _ = probe(monkeypatch, [part()])
    result = deciding.reconcile(sealed, [fragment])
    session = next(i for i in sealed['obligations'] if i['kind'] == bgp.SESSION_ESTABLISHED)
    finding = next(f for f in result.findings if f.obligation_id == session['obligation_id'])
    assert result.status == 'FAIL'
    assert finding.code == 'EVIDENCE_UNAVAILABLE'
    for text in ('unreadable (unknown_word)', '10.100.0.2', 'ios-01', 'P-probe'):
        assert text in finding.detail
    assert session['obligation_id'] in result.scope['intent']['obligations']
    assert any(f.status == 'met' for f in result.findings)


def test_unreadable_key_carried_and_presence_proven(monkeypatch):
    sealed, fragment, plan, _ = probe(monkeypatch, [part('whole')], omit=True)
    result = deciding.reconcile(sealed, [fragment])
    assert 'EVIDENCE_UNAVAILABLE' in result.codes
    assert 'subject_missing' not in result.summary
    index = FactIndex(plan.reads, [Observation(**fragment['observations'][0])], plan.obligations)
    item = next(i for i in plan.obligations if i.kind == bgp.SESSION_ESTABLISHED)
    fact = index.history(item)[0].family.get(item.subject)
    assert fact is not None and fact.unreadable == frozenset({'*'})
    present = c.Row(item.subject, 'present', c.Equals(True), c.Polarity.ASSERTED, 'point', 'point', 'probe')
    assert engine.evaluate_row(present, fact).status is c.RowStatus.PROVEN
    assert engine.evaluate_row(replace(present, polarity=c.Polarity.ABSENT), fact).status is c.RowStatus.REFUTED
    category = categories.get('bgp')
    # The probe category derives only the session claim, with its rows left to the category.
    monkeypatch.setitem(categories.REGISTRY, 'bgp', replace(category, rows=lambda item: (present,), omega=lambda intents: [
        replace(claim, rows=()) for claim in bgp.omega(intents) if claim.kind == bgp.SESSION_ESTABLISHED]))
    plan.obligations = [replace(item, rows=())]
    sealed = {**plan.to_dict(), 'digest': plan.digest()}
    fragment['plan_digest'] = plan.digest()
    assert deciding.reconcile(sealed, [fragment]).status == 'PASS'


@pytest.mark.parametrize('key', ['', 'not-an-address', '10.100.0.999'])
def test_unreadable_needs_key(monkeypatch, key):
    probe(monkeypatch, [])
    substitute_parse(monkeypatch, 'cisco.ios.ios', lambda raw: c.ParseResult(value(), (part(key=key),)))
    with pytest.raises(PackError, match='key.*domain'):
        bindings.declared_read('cisco.ios.ios', 'bgp.summary').parse('probe')


def test_parse_result_bgp_identical():
    expected = json.loads((FIXTURES / 'partial_read_bgp_values.json').read_text())
    for key, original in expected.items():
        if key == 'ios_no_neighbors':
            # The blank IOS capture now names why its local AS is unreadable.
            original = {**original, 'local_as_unreadable': 'empty_ios_summary'}
        vendor, state = key.split('_', 1)
        platform = 'cisco.ios.ios' if vendor == 'ios' else 'arista.eos.eos'
        suffix = 'txt' if vendor == 'ios' else 'json'
        parsed = bindings.declared_read(platform, 'bgp.summary').parse(
            (FIXTURES / f'{vendor}_bgp_summary_{state}.{suffix}').read_text())
        assert isinstance(parsed, c.ParseResult) and parsed.unreadable == ()
        assert json.dumps(dict(parsed.value), sort_keys=True) == json.dumps(original, sort_keys=True)


def test_untouched_parts_are_in_summary_without_changing_verdict(monkeypatch):
    sealed, fragment, _, _ = probe(monkeypatch, [part('untouched'), part(fields=['prefixes'])])
    result = deciding.reconcile(sealed, [fragment])
    assert result.status == 'PASS', result
    for text in ('10.100.0.3', 'P-other', 'P-probe'):
        assert text in result.summary


def test_consumed_parts_are_delivered_to_decoder(monkeypatch):
    sealed, fragment, plan, _ = probe(monkeypatch, [part()])
    seen = []

    def decode(device, values, cell, *, unreadable):
        seen.append(unreadable)
        family = bgp.decode(device, values, cell)
        return replace(family, records=tuple(replace(f, unreadable=frozenset({'state'}))
                                             for f in family.records))

    category = replace(bgp.CATEGORY, name='consumer', decode=decode, omega=relabelled_omega('consumer'),
                       kinds=tuple(replace(kind, temporal=False, witness=None) for kind in bgp.KINDS))
    monkeypatch.setitem(categories.REGISTRY, 'consumer', category)
    original = bindings.get('bgp', 'cisco.ios.ios')
    monkeypatch.setitem(bindings.REGISTRY, ('consumer', original.platform), replace(original, category='consumer'))
    # The consumer copy derives the same claims from the same intent, under its own name.
    plan.intents = [replace(i, category='consumer') for i in plan.intents]
    plan.obligations = [replace(claim, reads=item.reads) for claim, item in zip(
        obligations.sealed(plan.intents, plan.sampling_policy.required_samples), plan.obligations, strict=True)]
    sealed = {**plan.to_dict(), 'digest': plan.digest()}
    fragment['plan_digest'] = plan.digest()
    result = deciding.reconcile(sealed, [fragment])
    assert seen and seen[0]['bgp.summary'] == (part(),)
    assert 'EVIDENCE_UNAVAILABLE' in result.codes


def test_unreadable_condition_cannot_choose_proving_alternative(monkeypatch):
    _, fragment, plan, _ = probe(monkeypatch, [part(fields=['remote_as'])])
    index = FactIndex(plan.reads, [Observation(**fragment['observations'][0])], plan.obligations)
    item = next(i for i in plan.obligations if i.kind == bgp.SESSION_ESTABLISHED)
    fact = index.history(item)[0].family.get(item.subject)
    row = replace(bgp.rows_for(item)[0], field='state', expected=c.Conditional((
        (c.FieldIn('remote_as', frozenset({65002})), c.Equals('Established')),)))
    assert engine.evaluate_row(row, fact) == c.RowOutcome(c.RowStatus.UNKNOWN, 'unknown_word')


def test_touched_part_never_passes_before_or_after_replay(tmp_path, monkeypatch):
    _, _, plan, _ = probe(monkeypatch, [part()])
    clock = Clock()
    observed, _ = observing.observe_device(
        'ios-01', packs.for_platform('cisco.ios.ios'), [i.to_dict() for i in plan.obligations],
        lambda *args: 'probe', reads=plan.reads, policy=planning.SamplingPolicy(initial_delay=0),
        now=clock.now, sleep=clock.sleep)
    live = verdict.decide(plan.obligations, FactIndex(plan.reads, observed, plan.obligations), [],
                          policy=plan.sampling_policy)
    assert live.status == 'FAIL' and 'EVIDENCE_UNAVAILABLE' in live.codes
    stored = [o.to_dict() for o in observed]
    assert stored[0]['rounds'][0]['value'] == dict(observed[0].rounds[0].value)
    assert set(stored[0]['rounds'][0]) == {'round', 'value', 'timing', 'parts'}
    assert stored[0]['error'] is None
    sealed = {**plan.to_dict(), 'digest': plan.digest()}
    fragment = json.loads(json.dumps({'device': 'ios-01', 'plan_digest': plan.digest(), 'observations': stored}))
    replay = deciding.reconcile(sealed, [fragment])
    assert replay.status == 'FAIL' and 'EVIDENCE_UNAVAILABLE' in replay.codes
    run = decided_run(tmp_path, monkeypatch, sealed, [fragment])
    assert spool.read_document(run, 'verdict')['status'] == 'FAIL'
    with pytest.raises(AnsibleError):
        action(enforce_action, monkeypatch).run()
    spool.close_run()


def test_retained_unreadable_part_cannot_be_overruled_by_later_samples(monkeypatch):
    sealed, fragment, _, _ = probe(monkeypatch, [part()], rounds=3)
    for acquisition in fragment['observations'][0]['rounds'][1:]:
        acquisition['value'] = dict(acquisition['value'])
    assert deciding.reconcile(sealed, [fragment]).status == 'FAIL'


def test_acquisition_retains_and_serializes_parts():
    parsed = c.ParseResult(value(), (part(),))
    acquisition = Acquisition(0, parsed, {})
    assert acquisition.value.unreadable == (part(),)
    assert acquisition.to_dict()['value'] == value()
    assert set(acquisition.to_dict()) == {'round', 'value', 'timing', 'parts'}
    assert Acquisition.from_dict(acquisition.to_dict()).value.unreadable == (part(),)
