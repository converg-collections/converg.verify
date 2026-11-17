"""Clock anchors use device epochs and controller elapsed time through replay."""
import json
from copy import deepcopy
from dataclasses import replace
from pathlib import Path

import pytest
from ansible.errors import AnsibleError
from ansible_collections.converg.verify.plugins.plugin_utils import (
    adapters,
    artifact,
    bindings,
    deciding,
    engine,
    observing,
    packs,
    planning,
    preservation,
    spool,
)
from ansible_collections.converg.verify.plugins.plugin_utils import contract as c
from ansible_collections.converg.verify.plugins.plugin_utils.bindings import eos_bgp
from ansible_collections.converg.verify.plugins.plugin_utils.categories import bgp
from ansible_collections.converg.verify.plugins.plugin_utils.facts import FactIndex
from ansible_collections.converg.verify.plugins.plugin_utils.packs import eos, ios
from ansible_collections.converg.verify.plugins.plugin_utils.packs.base import PackError
from test_deciding import action, decided_run, enforce_action
from test_observing import Clock
from test_seal_logic import HOSTVARS, bgp_task

FIX = Path(__file__).parent / 'fixtures'


def eos_run(*, shutdown=True, window=60, wall='2026-09-28T01:27:30Z', reverse=False):
    peer = '10.100.253.1' if shutdown else '10.100.255.1'
    task = bgp_task(1, 'eos-01', peer, '65001', '65002')
    if shutdown:
        task['fields'] = adapters.for_action(task['action']).extract({
            'state': 'merged', 'config': {'as_number': '65002', 'neighbor': [
                {'neighbor_address': peer, 'remote_as': '65001', 'shutdown': True}]}})
    task.update(start_status='paired', started_monotonic=0, ended_monotonic=1,
                started_at=wall, ended_at=wall)
    plan = planning.build_plan([task], HOSTVARS)
    assert not plan.problems
    plan.run_id, plan.observation_started_at = 'clock-test', 20000.0
    plan.preservation['started_monotonic'] = 20005.0 - window
    if reverse:
        plan.reads.reverse()
    clock = Clock()
    clock.seconds = plan.observation_started_at
    calls = []

    def reader(command, timeout):
        calls.append(command)
        clock.seconds += 0.27
        name = 'eos_clock_silent.json' if command == 'show clock | json' else 'eos_bgp_summary_admin_down.json'
        return (FIX / name).read_text()

    observed, count = observing.observe_device('eos-01', eos.PACK,
        [item.to_dict() for item in plan.obligations], reader, reads=plan.reads,
        policy=plan.sampling_policy, started_at=plan.observation_started_at,
        now=clock.now, sleep=clock.sleep, utcnow=lambda: wall)
    sealed = {**plan.to_dict(), 'digest': plan.digest()}
    fragment = {'device': 'eos-01', 'plan_digest': plan.digest(),
                'observations': [o.to_dict() for o in observed]}
    return plan, sealed, fragment, deciding.reconcile(sealed, [fragment]), observed, count, calls


@pytest.mark.parametrize('shutdown,window,status,health,run', [
    (True, 60, 'PRESERVED', 'PROVEN', 'PASS'),
    (True, 12511, 'PRESERVED', 'PROVEN', 'PASS'),
    (True, 14011, 'REESTABLISHED', 'UNKNOWN', 'PASS'),
    (False, 60, 'PRESERVED', 'REFUTED', 'PASS'),
    (False, 12500, 'REFUTED', 'UNKNOWN', 'FAIL'),
])
def test_captured_epochs_through_reconcile_and_enforce(tmp_path, monkeypatch, shutdown, window, status, health, run):
    _plan, sealed, fragment, result, observed, count, calls = eos_run(shutdown=shutdown, window=window)
    finding, = result.preservation['findings']
    assert (result.status, finding['status'], finding['healthy_at_start']) == (run, status, health)
    assert finding['evidence_scope'] == 'interval'
    evidence = finding['evidence']
    assert evidence['age']['anchor_uncertainty_seconds'] == pytest.approx(.54)
    assert evidence['anchor']['read_id'] == 'platform.clock'
    assert 'anchor' not in evidence['age']
    # Fragments carry device values, never derived ages or anchor references.
    assert observed[0].rounds[0].value['neighbors']['10.100.255.1']['age']['seconds'] is None
    assert all('anchor' not in o['rounds'][0]['value'] for o in fragment['observations'])
    assert len(calls) == 2 * count
    if not shutdown:
        assert count == 1
        assert any((f.evidence_basis, f.evidence_scope) == ('age_witness', 'interval') for f in result.findings)
    body, _ = deciding.build_body_and_counts(sealed, [fragment])
    artifact.write(tmp_path, 'clock', result, body, {})
    assert artifact.recomputed_result(result, body)['status'] == run
    spool.close_run()
    try:
        decided_run(tmp_path, monkeypatch, sealed, [fragment])
        if run == 'PASS':
            assert action(enforce_action, monkeypatch).run()['converg_status'] == 'PASS'
        else:
            assert result.codes == ['PRESERVATION_REFUTED']
            with pytest.raises(AnsibleError, match='PRESERVATION_REFUTED'):
                action(enforce_action, monkeypatch).run()
    finally:
        spool.close_run()


def test_anchor_read_is_sealed_once_per_device_and_digest_bound():
    plan, sealed, _, _, _, _, _ = eos_run()
    assert [(r.read_id, r.command, r.cell) for r in plan.reads] == [
        ('bgp.summary', 'show ip bgp summary vrf default | json', bgp.CELL),
        ('platform.clock', 'show clock | json', c.Cell())]
    assert all(tuple(r.read for r in plan.reads) == item.reads for item in plan.obligations)
    plan.reads.pop()
    assert plan.digest() != sealed['digest']
    ios_plan = planning.build_plan([bgp_task(1, 'ios-01', '10.100.0.2', '65002', '65001')], HOSTVARS)
    # The IOS session claim adds its neighbor's detail read; IOS seals no clock read.
    assert [r.read_id for r in ios_plan.reads] == ['bgp.summary', bgp.NEIGHBOR_DETAIL_READ]
    assert bindings.read_for(ios.PLATFORM.platform, 'platform.clock', c.Cell()) is ios.CLOCK


def bracket(start, end):
    return {'read_started_at': '2026-09-28T00:00:00Z', 'read_ended_at': '2026-09-28T00:00:01Z',
            'read_started_monotonic': start, 'read_ended_monotonic': end}


def anchored(*, epoch=900.25, clock_start=10, witness_start=14, offset=0):
    value = eos_bgp.READS[0].parse((FIX / 'eos_bgp_summary_admin_down.json').read_text())
    family = bgp.decode('eos-01', {'bgp.summary': value}, bgp.CELL)
    family = replace(family, records=tuple(replace(f, values={**f.values, 'age': {
        **f.values['age'], 'transition_epoch': epoch}}) for f in family.records))
    source = eos_bgp.BINDING.witnesses[0]
    return engine.anchor_epochs(family, source,
        {'utc_time': 1000, 'controller_offset_seconds': offset},
        bracket(clock_start, clock_start + 2), bracket(witness_start, witness_start + 3)).records[-1]


@pytest.mark.parametrize('clock_start,witness_start,seconds', [(10, 14, 101.75), (14, 10, 93.75)])
def test_anchor_arithmetic_and_high_only_uncertainty(clock_start, witness_start, seconds):
    fact = anchored(clock_start=clock_start, witness_start=witness_start)
    age = fact.values['age']
    assert age['seconds'] == seconds and age['anchor_uncertainty_seconds'] == 5
    assert age['certified'] is True and age['granularity_seconds'] == 1
    assert engine.witness_bounds(eos_bgp.BINDING.witnesses[0], fact, 1) == (seconds - 3, seconds + 8)


def test_controller_wall_time_and_diagnostic_offset_never_enter_verdict():
    first = eos_run(wall='2000-01-01T00:00:00Z')[3]
    second = eos_run(wall='2099-01-01T00:00:00Z')[3]
    assert first.status == second.status == 'PASS'
    a, b = (r.preservation['findings'][0]['evidence'] for r in (first, second))
    assert a['age'] == b['age'] and a['age_bounds_seconds'] == b['age_bounds_seconds']
    assert anchored(offset=-1e12).values == anchored(offset=1e12).values


def test_drift_subtraction_blocks_boundary_preservation():
    source = eos_bgp.BINDING.witnesses[0]
    fact = anchored(epoch=2.5)  # low 996.5; uncertainty must not help the low bound.
    assert engine.preservation_outcome(bgp.CATEGORY.preservation, source, fact, 1, 996.4, 996.5)[0] == 'UNKNOWN'
    assert engine.preservation_outcome(bgp.CATEGORY.preservation, source, fact, 1, 996, 996.1)[0] == 'PRESERVED'
    sealed = eos_run()[1]
    assert sealed['sampling_policy']['clock_drift_bound_ppm'] == 100
    sealed['sampling_policy']['clock_drift_bound_ppm'] = 0
    with pytest.raises(observing.ObservationPlanError, match='drift'):
        observing.policy_from_plan(sealed)


@pytest.mark.parametrize('damage,message', [
    ('utc', 'finding alters its witness anchor'),
    ('both', 'finding alters its witness bounds'),
    ('width', 'finding alters its witness anchor'),
    ('anchor', 'anchored age without its anchor'),
    ('read', 'finding alters its witness anchor read'),
])
def test_anchor_replay_refusals(damage, message):
    result = eos_run()[3]
    report = deepcopy(result.preservation)
    evidence = report['findings'][0]['evidence']
    if damage in {'utc', 'both'}:
        evidence['anchor']['utc_time'] += 100
    if damage == 'both':
        evidence['age']['seconds'] += 100
    if damage == 'width':
        evidence['age'].pop('anchor_uncertainty_seconds')
    if damage == 'anchor':
        evidence.pop('anchor')
    if damage == 'read':
        evidence['anchor']['read_id'] = 'platform.other'
    with pytest.raises(ValueError, match=message):
        preservation.validate_result(report, result.status, result.codes)


@pytest.mark.parametrize('state,semantics', [('Established', 'established_duration'), ('Idle', 'since_last_established'),
                                          ('Idle (Admin)', 'since_last_established')])
def test_epoch_entry_range_and_fractional_grain(state, semantics):
    source = eos_bgp.BINDING.witnesses[0]
    for seconds, accepted in [(0, True), (.25, True), (777599.9, True), (777600, False), (-.1, False)]:
        age = {'basis': 'eos_epoch', 'seconds': seconds, 'granularity_seconds': 1, 'semantics': semantics}
        assert (source.entry_for(age, {'state': state}) is not None) is accepted
    assert len(source.certified) == 2


@pytest.mark.parametrize('changes', [{'utcTime': True}, {'utcTime': float('inf')}, {'utcTime': 0},
                                    {'clockSource': {'local': 1}}, {'timezone': ''}])
def test_eos_clock_parser_refuses_bad_fields(changes):
    raw = json.loads((FIX / 'eos_clock_silent.json').read_text())
    raw.update(changes)
    with pytest.raises(PackError):
        eos.parse_clock(json.dumps(raw))


@pytest.mark.parametrize('marker,authoritative', [('', True), ('*', False), ('.', False)])
def test_ios_clock_grammar_and_authority(marker, authoritative):
    value = ios.parse_clock(marker + '01:27:30.123 UTC Mon Sep 28 2026')
    assert value == {'device_time': 1790558850.123, 'authoritative': authoritative, 'timezone': 'UTC'}
    ios.CLOCK.schema(value)
    with pytest.raises(PackError):
        ios.parse_clock(marker + '25:27:30.123 UTC Mon Sep 28 2026')


def test_nonlocal_clock_is_recorded_without_claiming_a_capture():
    payload = json.loads((FIX / 'eos_clock_silent.json').read_text())
    payload['clockSource']['local'] = False
    assert eos.parse_clock(json.dumps(payload))['clock_source_local'] is False


@pytest.mark.parametrize('change', ['namespace', 'cell', 'enumerates', 'witnesses', 'schema'])
def test_shared_read_contract(change, monkeypatch):
    kwargs = {'namespace': {'read_id': 'bgp.clock'}, 'cell': {'cell': bgp.CELL},
              'enumerates': {'enumerates': True}, 'witnesses': {'witnesses': ('age',)}, 'schema': {'schema': None}}[change]
    platform = replace(eos.PLATFORM, shared_reads=(replace(eos.CLOCK, **kwargs),))
    monkeypatch.setitem(packs.REGISTRY, platform.platform, platform)
    with pytest.raises(ValueError):
        bindings._build_read_registry(bindings.REGISTRY)


def test_anchor_must_belong_to_same_platform():
    binding = replace(eos_bgp.BINDING, witnesses=(replace(eos_bgp.BINDING.witnesses[0], anchor_read='platform.other'),))
    with pytest.raises(ValueError, match='shared read of its platform'):
        bindings._check_witnesses({('bgp', binding.platform): binding})


def test_clock_value_schema_is_declared_and_applied_to_stored_observation(tmp_path):
    _, sealed, fragment, result, _, _, _ = eos_run()
    body, _ = deciding.build_body_and_counts(sealed, [fragment])
    body['observations'][1]['rounds'][0]['value']['utc_time'] = True
    with pytest.raises(artifact.ArtifactError, match='positive finite epoch'):
        artifact.write(tmp_path, 'bad-clock', result, body, {})


def test_clock_read_order_is_irrelevant_to_classification():
    assert eos_run(reverse=True)[3].preservation['findings'][0]['status'] == 'PRESERVED'


def test_missing_clock_round_never_borrows_another_round():
    plan, _, _, _, observed, _, _ = eos_run()
    observed[1] = replace(observed[1], rounds=())
    index = FactIndex(plan.reads, observed, plan.obligations)
    assert all(index.history(item) == () for item in plan.obligations)


def test_coherent_finding_edit_is_refused_by_real_recomputation(tmp_path, monkeypatch):
    from test_gate_replay import assert_refused
    _, sealed, fragment, _, _, _, _ = eos_run()
    spool.close_run()
    try:
        run = decided_run(tmp_path, monkeypatch, sealed, [fragment])
        record = spool.read_document(run, 'verdict')
        evidence = record['preservation']['findings'][0]['evidence']
        evidence['anchor']['utc_time'] += 100
        evidence['age']['seconds'] += 100
        evidence['age_bounds_seconds'] = [bound + 100 for bound in evidence['age_bounds_seconds']]
        assert_refused(run, record, monkeypatch)
    finally:
        spool.close_run()


def test_stored_clock_edit_breaks_controller_memory_anchor(tmp_path, monkeypatch):
    _, sealed, fragment, _, _, _, _ = eos_run()
    spool.close_run()
    try:
        run = decided_run(tmp_path, monkeypatch, sealed, [fragment])
        path, = run.path.glob('observations_*.json')
        document = json.loads(path.read_text())
        document['observations'][1]['rounds'][0]['value']['utc_time'] += 100
        path.write_text(json.dumps(document))
        with pytest.raises(AnsibleError, match='INTEGRITY_FAILED'):
            action(enforce_action, monkeypatch).run()
    finally:
        spool.close_run()



def test_binding_cannot_impersonate_a_shared_read_namespace():
    binding = replace(eos_bgp.BINDING, reads=(replace(eos_bgp.READS[0], read_id='platform.other'),))
    with pytest.raises(ValueError, match="declaring category's prefix"):
        bindings._build_read_registry({('bgp', binding.platform): binding})
