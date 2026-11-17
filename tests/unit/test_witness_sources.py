"""Read-owned witnesses and counter evidence through the real decision path."""
from dataclasses import replace
from types import SimpleNamespace

import bgp_detail
import pytest
from ansible_collections.converg.verify.plugins.plugin_utils import (
    bindings,
    catalogue,
    categories,
    deciding,
    engine,
    planning,
    verdict,
)
from ansible_collections.converg.verify.plugins.plugin_utils import contract as c
from ansible_collections.converg.verify.plugins.plugin_utils.bindings import eos_bgp, ios_bgp
from ansible_collections.converg.verify.plugins.plugin_utils.categories import bgp
from ansible_collections.converg.verify.plugins.plugin_utils.facts import FactIndex
from test_fact_index import inputs, temporal, value
from test_seal_logic import HOSTVARS, bgp_task


def counter_probe(monkeypatch, counts, *, ages=None, certified=None, resetting=True,
                  expected=None, required=3, witness='age', interval=5):
    fields = (*bgp.FIELDS, c.FactField('transitions', c.Role.COUNTER,
              lambda v: type(v) is int, refutes_stability=True),
              c.FactField('uptime', c.Role.WITNESS, lambda v: True, optional=True))
    source = replace(ios_bgp.AGE, resets_on_leaving=resetting,
                     certified=tuple(replace(entry, when=entry.when if resetting else None)
                                     for entry in ios_bgp.AGE.certified))

    def rows(item):
        if item.kind != bgp.SESSION_ESTABLISHED:
            return bgp.rows_for(item)
        return (c.Row(item.subject, 'state', expected or c.Equals('Established'), c.Polarity.ASSERTED,
                      'stable', 'interval' if witness else 'points', 'bgp.summary / state', witness=witness),)

    def decode(device, values, cell):
        family = bgp.decode(device, values, cell)
        return replace(family, records=tuple(c.FactRecord(f.subject, fields, {
            **f.values, 'transitions': f.values['prefixes'], 'uptime': f.values.get('age')})
            for f in family.records))

    def omega(intents):
        return [replace(item, rows=rows(item)) for item in bgp.omega(intents)]

    category = replace(bgp.CATEGORY, fields=fields, rows=rows, decode=decode, omega=omega,
                       kinds=tuple(replace(k, witness=witness) if k.name == bgp.SESSION_ESTABLISHED else k
                                   for k in bgp.KINDS))
    binding = replace(ios_bgp.BINDING, witnesses=(source, replace(source, name='uptime', certified=())),
                      reads=tuple(replace(r, witnesses=('age', 'uptime')) for r in ios_bgp.READS))
    monkeypatch.setitem(categories.REGISTRY, 'bgp', category)
    monkeypatch.setitem(bindings.REGISTRY, ('bgp', binding.platform), binding)
    # The probe's session claim reads the summary alone.
    bgp_detail.summary_only(monkeypatch)
    values = []
    for number, count in enumerate(counts):
        v = value(seconds=(100 + number * interval if ages is None else ages[number]))
        peer = v['neighbors']['10.100.0.2']
        peer['prefixes'] = count
        if certified is not None:
            peer['age']['certified'] = certified[number]
        values.append(v)
    policy = planning.SamplingPolicy(initial_delay=0, required_samples=required, interval=interval)
    sealed, fragment, plan, observed = inputs(values=values, policy=policy)
    index = FactIndex(plan.reads, [observed], plan.obligations)
    item = temporal(plan)
    result = deciding.reconcile(sealed, [fragment])
    verdict.validate_scope(result.scope, result.summary, result.preservation, result.status, sealed)
    return verdict.licence_for(item, index, policy), result, item, index, policy


@pytest.mark.parametrize('counts,code', [([5, 9], 'STATE_MISMATCH'), ([9, 5], 'EVIDENCE_UNAVAILABLE')])
def test_interval_needs_still_counters(monkeypatch, counts, code):
    licence, result, *_ = counter_probe(monkeypatch, counts, certified=[False, True], required=2)
    assert licence.scope != 'interval'
    assert code in result.codes and result.status == 'FAIL'


def test_counter_inconclusive_denies_interval(monkeypatch):
    licence, result, *_ = counter_probe(monkeypatch, [5, 9, 9], expected=c.OneOf({'Established', 'Idle'}))
    assert result.status == 'PASS'
    assert (licence.basis, licence.scope) == ('samples', 'points')


@pytest.mark.parametrize('counts,passes', [([5, 5, 5, 9, 9], False), ([5, 9, 9, 9, 9], True)])
def test_counter_check_covers_licence_span(monkeypatch, counts, passes):
    licence, result, *_ = counter_probe(monkeypatch, counts, witness=None)
    assert (result.status == 'PASS') is passes
    if passes:
        assert licence.scope == 'points'
    else:
        assert 'counter increased' in licence.failures['STATE_MISMATCH']


@pytest.mark.parametrize("counts", [[5], [5, 5, 5]])
def test_licence_source_from_row_witness(monkeypatch, counts):
    licence, result, *_ = counter_probe(monkeypatch, counts, witness='uptime', required=len(counts))
    assert result.status == 'PASS' and licence.scope == 'points'


def test_interval_lemma_implies_row(monkeypatch):
    licence, _, item, index, policy = counter_probe(monkeypatch, [5], required=1)
    assert licence.scope == 'interval'
    original = bindings.get('bgp', ios_bgp.BINDING.platform)
    source = original.witnesses[0]
    # This synthetic duration certifies a set wider than the singleton row.
    source = replace(source, certified=tuple(replace(e, when=c.FieldIn('state', {'Established', 'Idle'}))
                                            for e in source.certified))
    monkeypatch.setitem(bindings.REGISTRY, ('bgp', original.platform), replace(original, witnesses=(source,)))
    assert verdict.licence_for(item, index, policy).scope != 'interval'


def test_record_age_preservation_never_preserved():
    source = replace(ios_bgp.AGE, resets_on_leaving=False)
    fact = bgp.decode('ios-01', {'bgp.summary': value(seconds=100)}).records[0]
    assert engine.preservation_outcome(bgp.CATEGORY.preservation, source, fact, 1, 20, 25) == ('UNKNOWN', None)


@pytest.mark.parametrize('counts,ages', [([6, 6], [100, 0]), ([9, 5], [100, 105])])
def test_rebirth_refutes_and_clear_does_not_link(monkeypatch, counts, ages):
    licence, result, *_ = counter_probe(monkeypatch, counts, ages=ages, resetting=False, required=2 if ages[-1] == 0 else 1)
    assert licence.scope != 'interval'
    if ages[-1] == 0:
        assert result.codes == ['STATE_MISMATCH']
    else:
        assert result.status == 'PASS' and licence.scope == 'points'


def test_young_record_cannot_start_chain(monkeypatch):
    _, _, item, index, policy = counter_probe(monkeypatch, [6, 6], ages=[0, 1], resetting=False, interval=1)
    row = categories.get('bgp').rows(item)[0]
    assert verdict._record_chain(row, item, index, policy) == (1, 0)


def test_record_age_chain_spans_target(monkeypatch):
    licence, _, *_ = counter_probe(monkeypatch, [6] * 4, resetting=False)
    assert (licence.basis, licence.scope) == ('record_age', 'interval')
    licence, result, *_ = counter_probe(monkeypatch, [6] * 2, resetting=False)
    assert licence.scope != 'interval' and result.status == 'FAIL'


def test_record_age_span_from_chain_start(monkeypatch):
    licence, result, item, index, policy = counter_probe(
        monkeypatch, [6] * 4, ages=[100, 0, 5, 10], resetting=False)
    row = categories.get('bgp').rows(item)[0]
    assert verdict._record_chain(row, item, index, policy) == (2, 5)
    assert licence.scope != 'interval'
    assert result.status == 'PASS'  # Recovery at sampled points remains available.


def test_bounds_need_certified_flag_and_recheck_declaration():
    fact = SimpleNamespace(values={'state': 'Established', 'age': ios_bgp._age('00:00:50', 'Established')})
    assert engine.witness_bounds(ios_bgp.AGE, fact, 1) == (47, 53)
    fact.values['age']['certified'] = False
    assert engine.witness_bounds(ios_bgp.AGE, fact, 1) is None
    fact.values['age'].update(certified=True, granularity_seconds=3600)
    assert engine.witness_bounds(ios_bgp.AGE, fact, 1) is None


def test_catalogue_ceiling_mirrors_licence():
    from read_fixtures import index_for
    from test_age_witness import IOS, ITEM, run
    from test_device_clock import eos_run
    observed, _, _, _ = run(pack=IOS)
    items, index = index_for([ITEM], observed)
    assert verdict.licence_for(items[0], index, planning.SamplingPolicy()).scope == 'interval'
    plan, _, _, result, observed, _, _ = eos_run(shutdown=False)
    item = next(i for i in plan.obligations if i.kind == bgp.SESSION_ESTABLISHED)
    index = FactIndex(plan.reads, observed, plan.obligations)
    assert result.status == 'PASS'
    assert verdict.licence_for(item, index, plan.sampling_policy).scope == 'interval'
    for binding in (ios_bgp.BINDING, eos_bgp.BINDING):
        assert catalogue.kind_ceiling(bgp.CATEGORY, bgp.CATEGORY.kind(item.kind), binding) == 'interval'


def test_required_kind_reads_are_never_skipped(monkeypatch):
    category = replace(bgp.CATEGORY, kinds=tuple(replace(k, reads=(*k.reads, 'bgp.second')) for k in bgp.KINDS))
    monkeypatch.setitem(categories.REGISTRY, 'bgp', category)
    plan = planning.build_plan([bgp_task(1, 'ios-01', '10.100.0.2', '65002', '65001')], HOSTVARS)
    assert plan.problems and all(code == 'INTEGRITY_FAILED' for code, _ in plan.problems)
    assert all('bgp.second' in detail and 'claim kind' in detail for _, detail in plan.problems)
    assert not plan.reads and all(not item.reads for item in plan.obligations)


def test_platform_kind_reads_are_sealed_and_owned(monkeypatch):
    read = replace(ios_bgp.READS[0], read_id='bgp.second', command='show probe', witnesses=())
    binding = replace(ios_bgp.BINDING, reads=(*ios_bgp.READS, read),
                      kind_reads={bgp.SESSION_ESTABLISHED: ('bgp.second',)})
    monkeypatch.setitem(bindings.REGISTRY, ('bgp', binding.platform), binding)
    plan = planning.build_plan([bgp_task(1, 'ios-01', '10.100.0.2', '65002', '65001')], HOSTVARS)
    assert not plan.problems
    item = temporal(plan)
    index = FactIndex(plan.reads, [], plan.obligations)
    assert [index.read_for(item, ref).read_id for ref in item.reads] == ['bgp.summary', 'bgp.second']
    assert FactIndex._owned(bgp.CATEGORY, plan.reads) == {'bgp.summary', 'bgp.second'}


@pytest.mark.parametrize('change,match', [
    ('undeclared', 'undeclared witness'), ('field', 'witness field'),
    ('duplicate', 'more than one read'), ('kind', 'undeclared kind or read'),
    ('read', 'undeclared kind or read'), ('counter', 'refuting counter'),
])
def test_witness_registry_refuses_inconsistent_declarations(monkeypatch, change, match):
    binding = ios_bgp.BINDING
    if change == 'undeclared':
        binding = replace(binding, witnesses=())
    elif change == 'field':
        binding = replace(binding, witnesses=(replace(ios_bgp.AGE, name='state'),))
    elif change == 'duplicate':
        read = replace(binding.reads[0], read_id='bgp.second')
        binding = replace(binding, reads=(*binding.reads, read), kind_reads={bgp.SESSION_ESTABLISHED: ('bgp.second',)})
    elif change in {'kind', 'read'}:
        binding = replace(binding, kind_reads={
            'bgp.missing' if change == 'kind' else bgp.SESSION_ESTABLISHED:
            ('bgp.summary' if change == 'kind' else 'bgp.missing',)})
    else:
        binding = replace(binding, witnesses=(replace(ios_bgp.AGE, resets_on_leaving=False),))
    with pytest.raises(ValueError, match=match):
        bindings._check_witnesses({('bgp', binding.platform): binding})


def test_admission_witness_must_be_named():
    binding = replace(ios_bgp.BINDING, reads=tuple(replace(r, witnesses=('uptime',)) for r in ios_bgp.READS))
    admission = next(a for a in binding.admissions if a.witness == 'age')
    with pytest.raises(ValueError, match='point-only platform'):
        engine.validate_admission(bgp.CATEGORY, binding, admission)


def test_catalogue_needs_certified_source(monkeypatch):
    source = replace(ios_bgp.AGE, certified=())
    binding = replace(ios_bgp.BINDING, witnesses=(source,))
    monkeypatch.setitem(bindings.REGISTRY, ('bgp', binding.platform), binding)
    assert catalogue.kind_ceiling(bgp.CATEGORY, bgp.CATEGORY.kind(bgp.SESSION_ESTABLISHED), binding) == 'points'


def test_witness_lemma_rechecks_unknown_state():
    fact = SimpleNamespace(values={'state': 'Unknown', 'age': ios_bgp._age('00:01:40', 'Established')})
    assert engine.witness_bounds(ios_bgp.AGE, fact, 1) is None


def test_resolver_needs_read_witness(monkeypatch):
    binding = replace(ios_bgp.BINDING, reads=tuple(replace(r, witnesses=()) for r in ios_bgp.READS))
    monkeypatch.setitem(bindings.REGISTRY, ('bgp', binding.platform), binding)
    assert bindings.witness_source(binding.platform, 'bgp.summary', bgp.CELL, 'age') is None



def test_reset_semantics_must_be_explicit():
    with pytest.raises(TypeError, match='resets_on_leaving'):
        c.WitnessSource('age', c.WitnessKind.DURATION, 'probe')


def test_counter_refutation_requires_declaration(monkeypatch):
    from test_fact_index import inputs, temporal, value
    values = [value(seconds=100), value(seconds=105)]
    values[0]['neighbors']['10.100.0.2']['prefixes'] = 5
    values[1]['neighbors']['10.100.0.2']['prefixes'] = 9
    from ansible_collections.converg.verify.plugins.plugin_utils.records import Observation
    _, fragment, plan, _ = inputs(values=values)
    item = temporal(plan)
    # Every sealed read of the claim: the summary, and the neighbor detail with no timer.
    observed = [Observation(**entry) for entry in fragment['observations']]
    index = FactIndex(plan.reads, observed, plan.obligations)
    row = next(r for r in bgp.rows_for(item) if r.temporal == 'stable')
    first, last = (entry.family.get(row.subject) for entry in index.history(item))
    assert verdict._pair(row, first, last, item, index, plan.sampling_policy, 1) == ('still', {})



def test_registered_category_needs_preservation():
    category = replace(bgp.CATEGORY, preservation=None)
    with pytest.raises(TypeError, match='preservation spec'):
        categories._build_registry((SimpleNamespace(CATEGORY=category),))


def test_interval_ignores_pairs_before_witness_span(monkeypatch):
    # The reset at 0-to-5 precedes the final certified span [3, 15].
    licence, result, *_ = counter_probe(monkeypatch, [6] * 4, ages=[100, 5, 10, 15], required=2)
    assert result.status == "PASS"
    assert (licence.basis, licence.scope) == ("age_witness", "interval")
