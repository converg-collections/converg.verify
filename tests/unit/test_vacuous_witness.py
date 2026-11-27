"""A never-established record needs history to prove preservation over a window."""
from dataclasses import replace
from pathlib import Path

import pytest
from ansible_collections.converg.verify.plugins.plugin_utils import (
    bindings,
    deciding,
    engine,
    obligations,
    planning,
    preservation,
    verdict,
)
from ansible_collections.converg.verify.plugins.plugin_utils import contract as c
from ansible_collections.converg.verify.plugins.plugin_utils.bindings import ios_bgp
from ansible_collections.converg.verify.plugins.plugin_utils.categories import bgp
from ansible_collections.converg.verify.plugins.plugin_utils.facts import FactIndex
from ansible_collections.converg.verify.plugins.plugin_utils.records import Obligation, _plain
from read_fixtures import bgp_read, record, timing
from test_deciding import action, decided_run, enforce_action
from test_witness_sources import counter_probe

FIXTURES = Path(__file__).parent / 'fixtures'


def never_inputs(monkeypatch):
    read = bgp_read()
    item = Obligation('a' * 16, 'ios-01', bgp.PROCESS_PRESENT, '', {'local_as': 65001},
                      cell=bgp.CELL, category='bgp', reads=(read.read,))
    item = replace(item, rows=bgp.rows_for(item))
    # No intent derives a process claim alone yet: a bgp intent that derives one also derives
    # claims about a neighbor. This stand-in plays the missing intent, so both decision
    # boundaries derive exactly this claim and compare the sealed plan with it.
    monkeypatch.setattr(obligations, 'derive', lambda intents: [item])
    plan = planning.Plan(run_id='never-survivor', observation_started_at=0, devices=['ios-01'],
        reads=[read], obligations=[item], packs={'ios-01': ios_bgp.BINDING.platform},
        sampling_policy=planning.SamplingPolicy(initial_delay=0),
        preservation={'enabled': True, 'started_monotonic': 10, 'excluded': {}})
    observed = record(ios_bgp.READS[0].parse((FIXTURES / 'ios_bgp_summary_idle.txt').read_text()),
                      count=1, bracket=timing(30, 32))
    sealed = {**plan.to_dict(), 'digest': plan.digest()}
    fragment = {'device': 'ios-01', 'plan_digest': plan.digest(), 'observations': [observed.to_dict()]}
    return sealed, fragment


def test_never_is_unknown_with_a_named_reason_through_reconcile_and_enforce(tmp_path, monkeypatch):
    sealed, fragment = never_inputs(monkeypatch)
    result = deciding.reconcile(sealed, [fragment])
    assert result.status == 'PASS'
    finding = result.preservation['findings'][0]
    assert finding['status'] == 'UNKNOWN' and finding['healthy_at_start'] == 'UNKNOWN'
    assert finding['exclusion_reason'] == 'vacuous_needs_history'
    assert finding['in_scope'] is False
    observed = ios_bgp.READS[0].parse((FIXTURES / 'ios_bgp_summary_idle.txt').read_text())
    fact = bgp.decode('ios-01', {'bgp.summary': observed}).records[0]
    assert engine.preservation_outcome(
        bgp.CATEGORY.preservation, ios_bgp.AGE, fact, 1, 20, 22) == ('UNKNOWN', None)
    assert finding['evidence']['age_bounds_seconds'] is None
    assert finding['evidence']['window_bounds_seconds'] is None
    assert finding['detail'] == (
        "The session has not been Established since its record was created, and the record's "
        "age is not shown; whether it was Established before the change is unknown. "
        "Adding the converg.verify.baseline play before the first change and the device's transition history over "
        "the window would close this."
    )
    assert '1 not proven (never-established record needs pre-change history;' in result.summary
    assert 'converg.verify.baseline' in result.summary
    decided_run(tmp_path, monkeypatch, plan=sealed, fragments=[fragment])
    assert action(enforce_action, monkeypatch).run()['converg_status'] == 'PASS'


def test_never_replay_refuses_a_preserved_finding(monkeypatch):
    sealed, fragment = never_inputs(monkeypatch)
    result = deciding.reconcile(sealed, [fragment])
    result.preservation['findings'][0].update(status='PRESERVED', evidence_scope='interval', in_scope=True, exclusion_reason=None)
    with pytest.raises(ValueError, match='finding contradicts its retained witness'):
        preservation.validate_result(result.preservation, result.status, result.codes)


def test_vacuous_never_licenses_claim(monkeypatch):
    _, _, item, index, policy = counter_probe(monkeypatch, [5, 5, 5])
    binding = bindings.get('bgp', ios_bgp.BINDING.platform)
    source = replace(binding.witnesses[0], certified=(c.Certified(
        1, 0, 86400, c.FieldIn('state', {'Established'}), 'never_established'),))
    monkeypatch.setitem(bindings.REGISTRY, ('bgp', binding.platform), replace(binding, witnesses=(source,)))
    observations = []
    for observation in index.observations.values():
        rounds = []
        for acquisition in observation.rounds:
            value = _plain(acquisition.value)
            for peer in value['neighbors'].values():
                peer['age']['semantics'] = 'never_established'
            rounds.append(replace(acquisition, value=value))
        observations.append(replace(observation, rounds=tuple(rounds)))
    changed = FactIndex(list(index.reads.values()), observations, [item])
    licence = verdict.licence_for(item, changed, policy)
    assert licence.licensed and (licence.basis, licence.scope) == ('samples', 'points')
