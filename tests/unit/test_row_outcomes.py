"""Synthetic row contracts replay through publication and the actual enforcement gate.

The probe uses the BGP-shaped evidence envelope until generic schemas land. Prefix
counts stand in for a transition counter only in this test-registered decoder.
"""
import json
from copy import deepcopy
from dataclasses import replace
from pathlib import Path

import bgp_detail
import pytest
from ansible.errors import AnsibleError
from ansible_collections.converg.verify.plugins.plugin_utils import (
    artifact,
    bindings,
    categories,
    coverage,
    deciding,
    engine,
    planning,
    preservation,
    spool,
    verdict,
)
from ansible_collections.converg.verify.plugins.plugin_utils import contract as c
from ansible_collections.converg.verify.plugins.plugin_utils.bindings import ios_bgp
from ansible_collections.converg.verify.plugins.plugin_utils.categories import bgp
from ansible_collections.converg.verify.plugins.plugin_utils.records import Acquisition
from read_fixtures import record, timing
from test_contract import fact, row
from test_deciding import action, decided_run, enforce_action
from test_gate_replay import assert_refused
from test_seal_logic import HOSTVARS, bgp_task

CASES = json.loads((Path(__file__).parent / 'fixtures/row_outcomes.json').read_text())


@pytest.fixture(autouse=True)
def clean_spool():
    spool.close_run()
    yield
    spool.close_run()


def probe_inputs(monkeypatch, scenario, *, samples=None, missing_code='STATE_MISMATCH'):
    case = CASES[scenario]
    fields = (*bgp.FIELDS, c.FactField('optional_state', c.Role.STATE, lambda v: isinstance(v, str), True),
              c.FactField('transitions', c.Role.COUNTER, lambda v: type(v) is int, True, refutes_stability=True))
    expected = c.Equals('Established')
    if scenario.startswith('conditional'):
        expected = c.Conditional((
            (c.FieldIn('remote_as', frozenset({65003})), c.Equals('Idle')),
            (c.FieldIn('remote_as', frozenset({65002 if scenario == 'conditional_proven' else 65004})),
             c.Equals('Established')),
        ))

    def rows(item):
        if item.kind != bgp.SESSION_ESTABLISHED:
            return bgp.rows_for(item)
        return (c.Row(item.subject, 'optional_state' if scenario == 'optional_missing' else 'state',
                      expected, c.Polarity.ASSERTED,
                      'stable' if scenario == 'counter_delta' else 'point', 'points',
                      'bgp.summary / state', missing_code=missing_code),)

    def decode(device, values, cell):
        family = bgp.decode(device, values, cell)
        records = tuple(c.FactRecord(f.subject, fields, {**f.values,
                        'transitions': values['bgp.summary']['neighbors'][f.subject.key]['prefixes']})
                        for f in family.records)
        return replace(family, records=records)

    def omega(intents):
        return [replace(item, rows=rows(item)) for item in bgp.omega(intents)]

    category = replace(bgp.CATEGORY, fields=fields, rows=rows, decode=decode, omega=omega,
                       # The probe's session rows are sampled points, so its kinds declare no witness.
                       kinds=tuple(replace(kind, temporal=kind.temporal and scenario == 'counter_delta',
                                           witness=None) for kind in bgp.KINDS))
    monkeypatch.setitem(categories.REGISTRY, 'bgp', category)
    binding = replace(ios_bgp.BINDING, reads=tuple(replace(r, enumerates=case['enumerates'])
                                                 for r in ios_bgp.BINDING.reads))
    monkeypatch.setitem(bindings.REGISTRY, ('bgp', binding.platform), binding)
    # The probe's session claim reads the summary alone.
    bgp_detail.summary_only(monkeypatch)
    monkeypatch.setattr(bindings, '_READ_REGISTRY', bindings._build_read_registry(bindings.REGISTRY))
    policy = planning.SamplingPolicy(initial_delay=0)
    plan = planning.build_plan([bgp_task(1, 'ios-01', '10.100.0.2', '65002', '65001')], HOSTVARS,
                               sampling_policy=policy, preservation_enabled=False)
    plan.run_id = 'row-probe'
    plan.observation_started_at = 0
    assert not plan.problems
    rounds = []
    for n, sample in enumerate(case['samples'] if samples is None else samples):
        seconds, transitions = sample
        witness = ios_bgp._age(f'{seconds // 3600:02}:{seconds // 60 % 60:02}:{seconds % 60:02}', 'Established')
        neighbors = {} if case.get('absent') else {'10.100.0.2': {
            'state': 'Established', 'remote_as': 65002, 'prefixes': transitions, 'age': witness}}
        rounds.append(Acquisition(n, {'local_as': 65001, 'neighbors': neighbors}, timing(n * 5, n * 5)))
    observed = replace(record({}, read=plan.reads[0]), rounds=tuple(rounds))
    sealed = {**plan.to_dict(), 'digest': plan.digest()}
    fragment = {'device': 'ios-01', 'plan_digest': plan.digest(), 'observations': [observed.to_dict()]}
    return sealed, fragment


def replay_failure(tmp_path, monkeypatch, scenario, code):
    sealed, fragment = probe_inputs(monkeypatch, scenario)
    decision = deciding.reconcile(sealed, [fragment])
    assert decision.status == 'FAIL' and code in decision.codes
    assert decision.coverage == sealed['coverage']
    assert decision.scope['intent']['obligations'] == [i['obligation_id'] for i in sealed['obligations']]
    target = next(i['obligation_id'] for i in sealed['obligations'] if i['kind'] == bgp.SESSION_ESTABLISHED)
    assert target not in decision.scope['intent']['proven']
    finding = next(f for f in decision.findings if f.obligation_id == target)
    assert finding.code == code
    body, _ = deciding.build_body_and_counts(sealed, [fragment])
    projected = artifact.recomputed_result(decision, body)
    assert projected['failure_codes'] == decision.codes
    run = decided_run(tmp_path, monkeypatch, plan=sealed, fragments=[fragment])
    stored = spool.read_document(run, 'verdict')
    assert stored['failure_codes'] == decision.codes
    with pytest.raises(AnsibleError, match=code):
        action(enforce_action, monkeypatch).run()
    assert action(enforce_action, monkeypatch, args={'mode': 'audit'}).run()['converg_status'] == 'FAIL'
    # A forged PASS must reach the replay check, not merely the stored-FAIL branch.
    forged = deepcopy(stored)
    forged.update(status='PASS', failure_codes=[])
    intent = forged['scope']['intent']
    intent['proven'] = list(intent['obligations'])
    intent['evidence_scopes'] = ['point']
    for domain in intent['domains']:
        domain['proven'] = domain['obligations']
    intent['domain'] = verdict.render_domains(intent['domains'])
    forged['summary'] = 'intent met; scope: ' + verdict.scope_text(forged['scope'])
    assert_refused(run, forged, monkeypatch)
    return finding


def test_unmet_condition_stays_in_scope_through_reconcile_and_enforce(tmp_path, monkeypatch):
    finding = replay_failure(tmp_path, monkeypatch, 'conditional_unmet', 'EVIDENCE_UNAVAILABLE')
    assert 'condition_unmet' in finding.detail and 'bgp.summary / state' in finding.detail


def test_optional_missing_is_unknown_through_reconcile_and_enforce(tmp_path, monkeypatch):
    finding = replay_failure(tmp_path, monkeypatch, 'optional_missing', 'EVIDENCE_UNAVAILABLE')
    assert 'field_missing' in finding.detail


def test_absence_needs_enumeration_through_reconcile_and_enforce(tmp_path, monkeypatch):
    finding = replay_failure(tmp_path, monkeypatch, 'lookup_absent', 'INTEGRITY_FAILED')
    assert 'enumerating read' in finding.detail


def test_counter_delta_refutes_through_reconcile_and_enforce(tmp_path, monkeypatch):
    finding = replay_failure(tmp_path, monkeypatch, 'counter_delta', 'STATE_MISMATCH')
    assert 'counter increased by 1' in finding.detail
    assert 'between rounds 0 and 1' in finding.detail
    assert 'without a witness reset' not in finding.detail


def test_conditional_detail_names_alternative_through_reconcile_and_enforce(tmp_path, monkeypatch):
    sealed, fragment = probe_inputs(monkeypatch, 'conditional_proven')
    decision = deciding.reconcile(sealed, [fragment])
    assert decision.status == 'PASS', decision
    finding = next(f for f in decision.findings if f.detail)
    assert finding.detail == "10.100.0.2 / state: alternative 1: remote_as in [65002]; equals 'Established'"
    body, _ = deciding.build_body_and_counts(sealed, [fragment])
    assert artifact.recomputed_result(decision, body)['proof_details'] == [
        {'obligation_id': finding.obligation_id, 'detail': finding.detail}]
    run = decided_run(tmp_path, monkeypatch, plan=sealed, fragments=[fragment])
    stored = spool.read_document(run, 'verdict')
    assert stored['proof_details'][0]['detail'] == finding.detail
    assert action(enforce_action, monkeypatch).run()['converg_status'] == 'PASS'
    stored['proof_details'][0]['detail'] = 'alternative 0: another claim'
    assert_refused(run, stored, monkeypatch)


def test_row_reason_disjoint_from_availability():
    assert c.ROW_REASONS == {'value_differs', 'subject_missing', 'condition_unmet', 'field_missing', 'counter_reset', 'scope_undetermined'} | c.UNREADABLE_REASONS
    assert not c.ROW_REASONS & coverage.AVAILABILITY_REASONS
    assert not c.ROW_REASONS & preservation.AVAILABILITY_REASONS
    assert coverage.AVAILABILITY_REASONS == {
        'no_adapter_for_action', 'no_admission_for_leaf', 'unsupported_state', 'no_pack_for_platform',
        'no_reader_for_platform', 'host_unresolved', 'host_not_declared', 'arguments_withheld', 'no_subject_in_scope',
        'no_reader_for_cell', 'no_certified_enumeration', 'no_reader_for_leaf', 'no_reader_for_mode',
        'mode_required',
        'wrong_interface_type', 'no_reader_for_protocol', 'uncertified_read', 'unparsed_line_argument',
        'no_platform_default', 'written_leaf_and_alias_checks_skipped_non_mapping',
        'written_leaf_and_alias_checks_skipped_template', 'vaulted_value',
        'remote_as_from_peer_group', 'peer_group_entry', 'remote_as_not_named', 'remote_as_reset_by_replace',
        'not_activated_in_family', 'activation_not_named', 'superseded_by_later_task',
        'superseded_in_same_task', 'superseded_by_later_entry',
        'graceful_shutdown'}
    assert preservation.AVAILABILITY_REASONS == {
        'no_certified_age_witness', 'uncertified_clock_basis', 'unread_cell', 'missing_read_timing',
        'missing_change_start', 'timing_uncertainty', 'deleted_out_of_band', 'unread_cells', 'untouched_devices', 'record_age_needs_baseline', 'vacuous_needs_history', 'counter_reset_in_window', 'health_field_unreadable', 'population_undetermined',
        'baseline_missing', 'baseline_read_failed', 'baseline_link_undecidable'}
    for reason in coverage.AVAILABILITY_REASONS | preservation.AVAILABILITY_REASONS:
        with pytest.raises(ValueError):
            c.RowOutcome(c.RowStatus.UNKNOWN, reason)


def test_conditional_round_trip_first_match_and_unconditional_detail():
    expected = c.Conditional(((c.FieldIn('healthy', frozenset({True})), c.Equals(False)),
                              (None, c.Equals(True))))
    assert c.Conditional.from_dict(json.loads(json.dumps(expected.to_dict()))) == expected
    assert c.Row.from_dict(json.loads(json.dumps(row(expected=expected).to_dict()))) == row(expected=expected)
    assert engine.evaluate_row(row(expected=expected), fact()).status is c.RowStatus.REFUTED
    otherwise = engine.evaluate_row(row(expected=expected), fact(healthy=False))
    assert otherwise.status is c.RowStatus.PROVEN
    assert otherwise.detail == 'alternative 1: otherwise; equals True'
    missing = c.Conditional(((c.FieldIn('far_end', frozenset({True})), c.Equals(True)),))
    assert engine.evaluate_row(row(expected=missing), fact()) == c.RowOutcome(c.RowStatus.UNKNOWN, 'condition_unmet')
    strict = c.Conditional(((c.FieldIn('age', frozenset({True})), c.Equals(True)),))
    assert engine.evaluate_row(row(expected=strict), fact(age=1)).status is c.RowStatus.UNKNOWN
    with pytest.raises(TypeError, match='status explicitly'):
        bool(otherwise)


@pytest.mark.parametrize('samples,code', [
    ([[100, 5], [105, 5], [110, 5]], None),
    ([[100, 5], [2, 6], [7, 6]], 'STATE_MISMATCH'),
    ([[100, 5], [105, 4], [110, 4]], 'EVIDENCE_UNAVAILABLE'),
    ([[100, 5], [205, 6], [210, 6]], 'STATE_MISMATCH'),
])
def test_counter_refutation_does_not_need_a_witness(monkeypatch, samples, code):
    plan, fragment = probe_inputs(monkeypatch, 'counter_delta', samples=samples)
    result = deciding.reconcile(plan, [fragment])
    assert result.codes == ([] if code is None else [code])
    assert result.status == ('PASS' if code is None else 'FAIL')


def test_zero_delta_does_not_license_an_insufficient_sample_window(monkeypatch):
    plan, fragment = probe_inputs(monkeypatch, 'counter_delta', samples=[[1, 5], [6, 5]])
    assert deciding.reconcile(plan, [fragment]).codes == ['CONVERGENCE_TIMEOUT']


def test_counter_point_ceiling_and_missing_code_round_trip():
    assert c.evidence_ceiling(fact().fields, 'count') == 'point'
    assert engine.evaluate_row(row(field='count', expected=c.Equals(3)), fact(count=3)).status is c.RowStatus.PROVEN
    with pytest.raises(ValueError, match='ceiling'):
        engine.evaluate_row(row(field='count', ceiling='interval', witness='age'), fact(count=3))
    for code in ('STATE_MISMATCH', 'CONVERGENCE_TIMEOUT', 'EVIDENCE_UNAVAILABLE'):
        sealed = row(missing_code=code)
        assert c.Row.from_dict(json.loads(json.dumps(sealed.to_dict()))) == sealed
        assert ('missing_code' in sealed.to_dict()) == (code != 'STATE_MISMATCH')


@pytest.mark.parametrize('enumerates', [False, True])
@pytest.mark.parametrize('code', ['STATE_MISMATCH', 'CONVERGENCE_TIMEOUT', 'EVIDENCE_UNAVAILABLE'])
def test_absence_uses_the_declared_missing_code(monkeypatch, enumerates, code):
    monkeypatch.setitem(CASES, 'lookup_absent', {**CASES['lookup_absent'], 'enumerates': enumerates})
    plan, fragment = probe_inputs(monkeypatch, 'lookup_absent', missing_code=code)
    decision = deciding.reconcile(plan, [fragment])
    target = next(i['obligation_id'] for i in plan['obligations'] if i['kind'] == bgp.SESSION_ESTABLISHED)
    finding = next(f for f in decision.findings if f.obligation_id == target)
    assert finding.code == ('INTEGRITY_FAILED' if not enumerates and code == 'STATE_MISMATCH' else code)


def test_row_code_precedence_and_status_reasons():
    position = verdict.CODE_PRECEDENCE.index('OBSERVATION_FAILED')
    assert verdict.CODE_PRECEDENCE[position + 1] == 'EVIDENCE_UNAVAILABLE'
    assert c.RowOutcome(c.RowStatus.PROVEN).reason is None
    for status, reason in [(c.RowStatus.PROVEN, 'value_differs'),
                           (c.RowStatus.REFUTED, 'field_missing'),
                           (c.RowStatus.UNKNOWN, 'subject_missing')]:
        with pytest.raises(ValueError):
            c.RowOutcome(status, reason)


def test_bgp_prefix_growth_does_not_refute_session_stability(tmp_path, monkeypatch):
    from test_fact_index import inputs, value

    values = [value(seconds=100 + n * 5) for n in range(3)]
    for n, current in enumerate(values):
        current['neighbors']['10.100.0.2']['prefixes'] = 5 + n
    plan, fragment, _, _ = inputs(values=values)
    decision = deciding.reconcile(plan, [fragment])
    assert decision.status == 'PASS', decision
    run = decided_run(tmp_path, monkeypatch, plan=plan, fragments=[fragment])
    assert spool.read_document(run, 'verdict')['status'] == 'PASS'
    assert action(enforce_action, monkeypatch).run()['converg_status'] == 'PASS'


def test_only_counters_can_declare_stability_refutation():
    with pytest.raises(ValueError, match='only a counter'):
        c.FactField('state', c.Role.STATE, lambda v: True, refutes_stability=True)


def test_bgp_retained_absence_preserves_session_diagnostic(tmp_path, monkeypatch):
    from test_fact_index import inputs

    plan, fragment, _, _ = inputs(values=[{'local_as': 65001, 'neighbors': {}}] * 3)
    decision = deciding.reconcile(plan, [fragment])
    target = next(i['obligation_id'] for i in plan['obligations'] if i['kind'] == bgp.SESSION_ESTABLISHED)
    finding = next(f for f in decision.findings if f.obligation_id == target)
    assert finding.code == 'STATE_MISMATCH'
    assert finding.detail == (
        'neighbor 10.100.0.2 has no row in the IPv4 unicast summary on ios-01; '
        'it is either not configured or not activated in IPv4 unicast, '
        'and this read cannot tell which.')
    run = decided_run(tmp_path, monkeypatch, plan=plan, fragments=[fragment])
    assert spool.read_document(run, 'verdict')['failure_codes'] == decision.codes
    with pytest.raises(AnsibleError, match='STATE_MISMATCH'):
        action(enforce_action, monkeypatch).run()


def test_missing_code_wire_default_preserves_legacy_failure_codes():
    for failure, missing in [('CONVERGENCE_TIMEOUT', 'CONVERGENCE_TIMEOUT'),
                             ('CONVERGENCE_TIMEOUT', 'STATE_MISMATCH')]:
        expected = row(failure_code=failure, missing_code=missing)
        encoded = expected.to_dict()
        assert ('missing_code' in encoded) == (failure != missing)
        assert c.Row.from_dict(json.loads(json.dumps(encoded))) == expected
