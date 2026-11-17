"""Review probes run through device decoding, decide, and enforce."""
import json
from copy import deepcopy
from dataclasses import replace
from pathlib import Path

import bgp_detail
import pytest
from ansible.errors import AnsibleError
from ansible_collections.converg.verify.plugins.plugin_utils import (
    bindings,
    categories,
    observing,
    packs,
    planning,
    preservation,
    spool,
)
from ansible_collections.converg.verify.plugins.plugin_utils import (
    contract as c,
)
from ansible_collections.converg.verify.plugins.plugin_utils.bindings import eos_bgp
from test_deciding import action, decided_run, enforce_action
from test_gate_replay import rewrite_verdict
from test_observing import Clock
from test_seal_logic import HOSTVARS, bgp_task

FIXTURES = Path(__file__).parent / 'fixtures'


@pytest.fixture(autouse=True)
def clean_spool():
    spool.close_run()
    spool.clear_capture_failure()
    yield
    spool.close_run()
    spool.clear_capture_failure()


def execute(tmp_path, monkeypatch, raw, *, vendor='eos'):
    task = bgp_task(1, f'{vendor}-01', '10.100.0.1' if vendor == 'eos' else '10.100.0.2',
                    '65001' if vendor == 'eos' else '65002', '65002' if vendor == 'eos' else '65001')
    task.update(start_status='paired', started_monotonic=0, ended_monotonic=1)
    plan = planning.build_plan([task], HOSTVARS)
    plan.run_id, plan.observation_started_at = 'review-regression', 10
    clock = Clock()
    clock.seconds = 10
    # An IOS session claim's neighbor detail read answers with the complete no-timer record.
    details = {**bgp_detail.no_timer(), 'show clock | json': (FIXTURES / 'eos_clock_silent.json').read_text()}
    observed, _ = observing.observe_device(plan.devices[0], packs.for_platform(plan.packs[plan.devices[0]]),
        [item.to_dict() for item in plan.obligations],
        lambda command, timeout: details.get(command, raw),
        reads=plan.reads, policy=plan.sampling_policy, started_at=10, now=clock.now, sleep=clock.sleep,
        utcnow=lambda: '2026-09-24T00:00:20Z')
    sealed = {**plan.to_dict(), 'digest': plan.digest()}
    fragments = [{'device': plan.devices[0], 'plan_digest': plan.digest(),
                  'observations': [item.to_dict() for item in observed]}]
    run = decided_run(tmp_path, monkeypatch, sealed, fragments)
    result = spool.read_document(run, 'verdict')
    replay = action(enforce_action, monkeypatch, args={'mode': 'audit'}).run()
    assert replay['converg_status'] == result['status']
    return result, run


def eos_raw():
    raw = json.loads((FIXTURES / 'eos_bgp_summary_established.json').read_text())
    peers = raw['vrfs']['default']['peers']
    peers['10.100.0.9'] = dict(peers['10.100.0.1'])
    return raw


@pytest.mark.parametrize('mark', ['state', '*'])
@pytest.mark.parametrize('interval', [False, True])
def test_unreadable_health_is_unknown_through_actions(tmp_path, monkeypatch, mark, interval):
    raw = eos_raw()
    raw['vrfs']['default']['peers']['10.100.0.9']['peerStateIdleReason'] = 'UncertifiedReason'
    if mark == '*':
        from ansible_collections.converg.verify.plugins.plugin_utils.categories import bgp

        def decode(device, values, cell):
            family = bgp.decode(device, values, cell)
            return replace(family, records=tuple(
                replace(fact, unreadable=frozenset({'*'})) if fact.subject.key == '10.100.0.9' else fact for fact in family.records))

        monkeypatch.setitem(categories.REGISTRY, 'bgp', replace(bgp.CATEGORY, decode=decode))
    binding = replace(eos_bgp.BINDING, reads=tuple(
        replace(read, witnesses=read.witnesses if interval else ()) for read in eos_bgp.READS))
    monkeypatch.setitem(bindings.REGISTRY, ('bgp', binding.platform), binding)
    monkeypatch.setattr(bindings, '_READ_REGISTRY', bindings._build_read_registry(bindings.REGISTRY))
    result, run = execute(tmp_path, monkeypatch, json.dumps(raw))
    assert result['status'] == 'PASS'
    finding, = result['preservation']['findings']
    assert finding['status'] == 'UNKNOWN'
    assert finding['exclusion_reason'] == 'health_field_unreadable'
    assert 'state' in finding['detail']
    assert mark in finding['evidence']['unreadable']
    assert action(enforce_action, monkeypatch).run()['converg_status'] == 'PASS'
    forged = deepcopy(result)
    finding = forged['preservation']['findings'][0]
    finding.update(status='HEALTHY_AT_READ', claim='healthy_at_read', evidence_scope='point',
                   in_scope=True, exclusion_reason=None)
    forged['preservation']['counts'].update(unknown=0, healthy_at_read=1)
    with pytest.raises(ValueError, match='unreadable'):
        preservation.validate_result(forged['preservation'], forged['status'], forged['failure_codes'])
    rewrite_verdict(run, forged)
    with pytest.raises(AnsibleError, match='unreadable'):
        action(enforce_action, monkeypatch).run()


def test_health_source_and_interval_respect_unreadable():
    from ansible_collections.converg.verify.plugins.plugin_utils import engine
    from ansible_collections.converg.verify.plugins.plugin_utils.categories import bgp
    from test_preservation import integrated
    result, _, _ = integrated()
    evidence = result.preservation['findings'][0]['evidence']
    for mark in ('state', '*'):
        fact = c.FactRecord(c.SubjectKey('ios-01', bgp.CELL, 'peer'),
                            bgp.FIELDS, {**evidence['fields'], 'present': True, 'remote_as': 65002,
                                         'age': evidence['age'], 'key': 'peer', 'local_as': 65001}, frozenset({mark}))
        assert not bgp.CATEGORY.preservation.health.holds(fact)
        source = bindings.for_category('bgp')[0].witnesses[0]
        assert engine.preservation_outcome(bgp.CATEGORY.preservation, source, fact, 1, 20, 22) == ('UNKNOWN', None)


@pytest.mark.parametrize('selected', [False, True])
def test_conditional_health_reads_only_reached_fields(tmp_path, monkeypatch, selected):
    from ansible_collections.converg.verify.plugins.plugin_utils.categories import bgp

    condition = c.FieldIn('remote_as', frozenset({65001}))
    alternatives = ((condition, c.Equals('Established')), (None, c.Equals('Established')))
    if not selected:
        alternatives = tuple(reversed(alternatives))
    health = c.Health('state', c.Conditional(alternatives))

    def decode(device, values, cell):
        family = bgp.decode(device, values, cell)
        return replace(family, records=tuple(
            replace(fact, unreadable=frozenset({'remote_as'}), unreadable_reasons={'remote_as': 'unknown_word'}) if fact.subject.key == '10.100.0.9' else fact
            for fact in family.records))

    category = replace(bgp.CATEGORY, decode=decode, preservation=replace(bgp.CATEGORY.preservation, health=health))
    monkeypatch.setitem(categories.REGISTRY, 'bgp', category)
    binding = replace(eos_bgp.BINDING, reads=tuple(replace(read, witnesses=()) for read in eos_bgp.READS))
    monkeypatch.setitem(bindings.REGISTRY, ('bgp', binding.platform), binding)
    monkeypatch.setattr(bindings, '_READ_REGISTRY', bindings._build_read_registry(bindings.REGISTRY))
    result, _ = execute(tmp_path, monkeypatch, json.dumps(eos_raw()))
    finding, = result['preservation']['findings']
    assert finding['status'] == ('UNKNOWN' if selected else 'HEALTHY_AT_READ')
    if selected:
        assert finding['exclusion_reason'] == 'health_field_unreadable'
        assert finding['detail'] == 'Health field unreadable: remote_as (unknown_word); preservation is unknown.'
    assert action(enforce_action, monkeypatch).run()['converg_status'] == 'PASS'


@pytest.mark.parametrize('expected,actual,expected_status', [
    (c.Equals({'value': 1}), {'value': True}, 'FAIL'),
    (c.OrderedEquals(({'value': 1},)), [{'value': True}], 'FAIL'),
    (c.OrderedSubsequence(({'options': {'value': 1}},), partial=True), [{'options': {'value': True}}], 'FAIL'),
    (c.Equals({'value': 1}), {'value': '1'}, 'FAIL'),
    (c.Equals({'value': [1]}), {'value': [True]}, 'FAIL'),
    (c.Equals({'value': [1]}), {'value': [1]}, 'PASS'),
])
def test_nested_comparison_through_actions(tmp_path, monkeypatch, expected, actual, expected_status):
    from collections.abc import Mapping

    from ansible_collections.converg.verify.plugins.plugin_utils.bindings import ios_bgp
    from ansible_collections.converg.verify.plugins.plugin_utils.categories import bgp

    fields = (*bgp.FIELDS, c.FactField('proof_value', c.Role.CONFIG, lambda value: isinstance(value, (Mapping, list, tuple))))

    def rows(item):
        if item.kind != bgp.SESSION_ESTABLISHED:
            return bgp.rows_for(item)
        return (c.Row(item.subject, 'proof_value', expected, c.Polarity.ASSERTED, 'point', 'point', 'bgp.summary / proof_value'),)

    def decode(device, values, cell):
        family = bgp.decode(device, values, cell)
        return replace(family, records=tuple(c.FactRecord(fact.subject, fields,
            {**fact.values, 'proof_value': values['bgp.summary']['proof_value']}) for fact in family.records))

    def omega(intents):
        return [replace(item, rows=rows(item)) for item in bgp.omega(intents)]

    def schema(value):
        assert set(value) == {'local_as', 'neighbors', 'proof_value'}
        bgp.validate_summary({key: entry for key, entry in value.items() if key != 'proof_value'})

    category = replace(bgp.CATEGORY, fields=fields, rows=rows, decode=decode, omega=omega,
                       kinds=tuple(replace(kind, temporal=False, witness=None) for kind in bgp.KINDS))
    binding = replace(ios_bgp.BINDING, reads=tuple(replace(read, parse=json.loads, schema=schema) for read in ios_bgp.READS))
    monkeypatch.setitem(categories.REGISTRY, 'bgp', category)
    monkeypatch.setitem(bindings.REGISTRY, ('bgp', binding.platform), binding)
    monkeypatch.setattr(bindings, '_READ_REGISTRY', bindings._build_read_registry(bindings.REGISTRY))
    # The probe's session claim reads the JSON summary alone.
    bgp_detail.summary_only(monkeypatch)
    raw = {'local_as': 65001, 'neighbors': {'10.100.0.2': {'remote_as': 65002, 'state': 'Established', 'prefixes': 0}},
           'proof_value': actual}
    result, _ = execute(tmp_path, monkeypatch, json.dumps(raw), vendor='ios')
    assert result['status'] == expected_status
    if expected_status == 'FAIL':
        with pytest.raises(AnsibleError, match='STATE_MISMATCH'):
            action(enforce_action, monkeypatch).run()
    else:
        assert action(enforce_action, monkeypatch).run()['converg_status'] == 'PASS'


@pytest.mark.parametrize('left,right', [
    ({'nested': (True,)}, {'nested': (1,)}),
    (frozenset({(True,)}), frozenset({(1,)})),
    ({True: 'value'}, {1: 'value'}),
    ((frozenset({True}),), (frozenset({1}),)),
    (True, 1), (1, 1.0),
])
def test_every_supported_container_matches_types_recursively(left, right):
    from ansible_collections.converg.verify.plugins.plugin_utils import engine

    assert engine.evaluate_expectation(c.Equals(left), c.Equals(right).value).status is c.RowStatus.REFUTED
    assert engine.evaluate_expectation(c.Equals(left), c.Equals(left).value).status is c.RowStatus.PROVEN


@pytest.mark.parametrize('health', [
    c.Health('present', c.Equals(True)),
    c.Health('state', c.OneOf(frozenset({'Established', 'Idle', 'Idle (Admin)'}))),
    c.Health('state', c.Conditional(((c.FieldIn('present', frozenset({True})),
                                    c.OneOf(frozenset({'Established', 'Idle', 'Idle (Admin)'}))),))),
])
def test_presence_only_health_has_one_scope_note_and_no_endpoint(tmp_path, monkeypatch, health):
    from types import SimpleNamespace

    from ansible_collections.converg.verify.plugins.plugin_utils.categories import bgp

    category = replace(bgp.CATEGORY, preservation=c.PreservationSpec(health, None, bgp.describe_preservation))
    assert categories._build_registry((SimpleNamespace(CATEGORY=category),))['bgp'] is category
    monkeypatch.setitem(categories.REGISTRY, 'bgp', category)
    raw = eos_raw()
    peers = raw['vrfs']['default']['peers']
    peers['10.100.0.9']['peerState'] = 'Idle'
    peers['10.100.0.8'] = dict(peers['10.100.0.1'])
    result, run = execute(tmp_path, monkeypatch, json.dumps(raw))
    assert result['status'] == 'PASS'
    findings = result['preservation']['findings']
    assert len(findings) == 2
    assert all(finding['status'] == 'UNKNOWN' and finding['exclusion_reason'] == 'uncertified_clock_basis'
               for finding in findings)
    assert result['preservation']['counts']['unknown'] == 2
    note = 'bgp makes no endpoint claim because its health rule is presence only'
    assert result['preservation']['scope'].count(note) == 1
    assert result['summary'].count(note) == 1
    assert action(enforce_action, monkeypatch).run()['converg_status'] == 'PASS'
    # A retained endpoint must be refused even if its retained value meets the rule.
    from ansible_collections.converg.verify.plugins.plugin_utils import deciding
    from test_endpoint_preservation import bgp_survivors

    # Temporarily use meaningful health to obtain a complete endpoint evidence shape.
    monkeypatch.setitem(categories.REGISTRY, 'bgp', bgp.CATEGORY)
    binding = replace(eos_bgp.BINDING, reads=tuple(replace(read, witnesses=()) for read in eos_bgp.READS))
    monkeypatch.setitem(bindings.REGISTRY, ('bgp', binding.platform), binding)
    monkeypatch.setattr(bindings, '_READ_REGISTRY', bindings._build_read_registry(bindings.REGISTRY))
    _, plan, fragments = bgp_survivors()
    report = deciding.reconcile(plan, fragments).preservation
    finding = report['findings'][0]
    assert finding['status'] == 'HEALTHY_AT_READ'
    monkeypatch.setitem(categories.REGISTRY, 'bgp', category)
    forged = deepcopy(result)
    finding['evidence']['state'] = True if health.field == 'present' else 'Established'
    finding['evidence']['fields'] = {health.field: finding['evidence']['state'], **(
        {'present': True} if isinstance(health.expected, c.Conditional) else {})}
    forged['preservation']['findings'] = [finding]
    forged['preservation']['counts'].update(unknown=0, healthy_at_read=1)
    with pytest.raises(ValueError, match='presence only'):
        preservation.validate_result(forged['preservation'], forged['status'], forged['failure_codes'])
    rewrite_verdict(run, forged)
    with pytest.raises(AnsibleError, match='presence only'):
        action(enforce_action, monkeypatch).run()


def test_presence_only_health_retains_certified_interval(tmp_path, monkeypatch):
    from ansible_collections.converg.verify.plugins.plugin_utils.categories import bgp
    from test_preservation import integrated

    category = replace(bgp.CATEGORY, preservation=replace(bgp.CATEGORY.preservation,
                       health=c.Health('present', c.Equals(True))))
    monkeypatch.setitem(categories.REGISTRY, 'bgp', category)
    result, plan, fragment = integrated()
    assert result.preservation, result.summary
    assert result.preservation['findings'][0]['status'] == 'PRESERVED'
    decided_run(tmp_path, monkeypatch, plan, [fragment])
    assert action(enforce_action, monkeypatch).run()['converg_status'] == 'PASS'


@pytest.mark.parametrize('vendor', ['eos', 'ios'])
def test_interval_cell_falls_back_to_readable_endpoint(tmp_path, monkeypatch, vendor):
    if vendor == 'eos':
        raw = json.dumps(eos_raw())
    else:
        raw = (FIXTURES / 'ios_bgp_summary_established.txt').read_text()
        line = next(line for line in raw.splitlines() if line.startswith('10.100.0.2'))
        raw += line.replace('10.100.0.2', '10.100.0.9').replace('00:01:57', '8d00h') + '\n'
    result, _ = execute(tmp_path, monkeypatch, raw, vendor=vendor)
    finding, = result['preservation']['findings']
    assert finding['status'] == 'HEALTHY_AT_READ'
    assert finding['claim'] == 'healthy_at_read' and finding['evidence_scope'] == 'point'
    assert finding['healthy_at_start'] == 'UNKNOWN' and finding['in_scope']
    assert 'outside the certified range' in finding['detail']
    assert action(enforce_action, monkeypatch).run()['converg_status'] == 'PASS'


@pytest.mark.parametrize('seconds,original', [(100, 'PRESERVED'), (5, 'REESTABLISHED')])
def test_replay_refuses_endpoint_when_interval_is_proven(tmp_path, monkeypatch, seconds, original):
    from test_preservation import integrated

    result, plan, fragment = integrated(seconds=seconds)
    assert result.preservation['findings'][0]['status'] == original
    run = decided_run(tmp_path, monkeypatch, plan, [fragment])
    assert action(enforce_action, monkeypatch).run()['converg_status'] == 'PASS'
    record = spool.read_document(run, 'verdict')
    finding = record['preservation']['findings'][0]
    finding.update(status='HEALTHY_AT_READ', claim='healthy_at_read', evidence_scope='point', healthy_at_start='UNKNOWN')
    record['preservation']['counts'][original.lower()] -= 1
    record['preservation']['counts']['healthy_at_read'] += 1
    with pytest.raises(ValueError, match='interval outcome'):
        preservation.validate_result(record['preservation'], record['status'], record['failure_codes'])
    rewrite_verdict(run, record)
    with pytest.raises(AnsibleError, match='interval outcome'):
        action(enforce_action, monkeypatch).run()


def test_uncertain_interval_keeps_proven_endpoint(tmp_path, monkeypatch):
    from test_preservation import integrated

    result, plan, fragment = integrated(seconds=22)
    assert result.preservation['findings'][0]['status'] == 'HEALTHY_AT_READ'
    assert 'overlaps the change boundary' in result.preservation['findings'][0]['detail']
    decided_run(tmp_path, monkeypatch, plan, [fragment])
    assert action(enforce_action, monkeypatch).run()['converg_status'] == 'PASS'


@pytest.mark.parametrize('seconds', [100, 5, 22])
def test_replay_requires_explicit_drift_bound(tmp_path, monkeypatch, seconds):
    from test_preservation import integrated

    _result, plan, fragment = integrated(seconds=seconds)
    run = decided_run(tmp_path, monkeypatch, plan, [fragment])
    assert action(enforce_action, monkeypatch).run()['converg_status'] == 'PASS'
    record = spool.read_document(run, 'verdict')
    del record['preservation']['findings'][0]['evidence']['clock_drift_bound_ppm']
    with pytest.raises(ValueError, match='clock drift bound'):
        preservation.validate_result(record['preservation'], record['status'], record['failure_codes'])
    rewrite_verdict(run, record)
    with pytest.raises(AnsibleError, match='clock drift bound'):
        action(enforce_action, monkeypatch).run()
