"""Real partial parsers cross the stored evidence and enforcement boundary."""
import json
from collections.abc import Mapping
from copy import deepcopy
from dataclasses import replace

import pytest
from ansible.errors import AnsibleError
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
    preservation,
    spool,
    verdict,
)
from ansible_collections.converg.verify.plugins.plugin_utils import contract as c
from ansible_collections.converg.verify.plugins.plugin_utils.bindings import ios_lag, ios_vrf
from ansible_collections.converg.verify.plugins.plugin_utils.bindings import lag_fields as lf
from ansible_collections.converg.verify.plugins.plugin_utils.bindings import vrf_fields as vf
from ansible_collections.converg.verify.plugins.plugin_utils.bindings.part_rules import REASONS
from ansible_collections.converg.verify.plugins.plugin_utils.categories import bgp
from ansible_collections.converg.verify.plugins.plugin_utils.facts import FactIndex
from ansible_collections.converg.verify.plugins.plugin_utils.records import (
    Acquisition,
    Obligation,
    Observation,
    canonical_parts,
)
from derived_gate import probe_task
from ospf_set_gate import IOS, install, plan_for, raw
from test_deciding import action, decided_run, enforce_action
from test_eos_admin_shutdown import PEER, shutdown_run
from test_observing import Clock
from test_seal_logic import HOSTVARS
from test_vrf_parts import DETAIL, capture
from test_witness import check, evidence_path


@pytest.fixture(autouse=True)
def clean_spool():
    spool.close_run()
    spool.clear_capture_failure()
    yield
    spool.close_run()
    spool.clear_capture_failure()


def parser_plan(monkeypatch, case):
    """Test-only categories consume real VRF and LAG parsers unchanged."""
    if case == 'vrf':
        name, read_id, parser, domain = 'vrf', vf.DETAIL_READ, ios_vrf.parse_detail, vf.vrf_key
        source = capture(DETAIL).replace('    Lo102 ', '    Nve102')
        table, key, field, expected = 'vrfs', 'CV_B', 'interfaces', ('Loopback102',)
        field_domain = lambda v: isinstance(v, (list, tuple)) and all(isinstance(i, str) for i in v)
    else:
        name, read_id, parser, domain = 'lag', lf.SUMMARY_READ, ios_lag.parse_summary, lf.key_domain(IOS)
        source = raw('ios_etherchannel_summary_bndl_susp.txt').replace('Gi4(susp)', 'Gi4(sus)')
        table, key, field, expected = 'members', 'GigabitEthernet4', 'member_state', 'bundled'
        field_domain = lambda v: v in {'bundled', 'suspended'}
    fields = (c.FactField('present', c.Role.STATE, lambda v: v is True),
              c.FactField(field, c.Role.STATE, field_domain, optional=True))

    def decode(device, values, cell):
        return c.FamilyFacts(tuple(c.FactRecord(c.SubjectKey(device, cell, subject), fields,
            {'present': True, **({field: record[field]} if field in record else {})})
            for subject, record in values[read_id][table].items()))

    def rows(item):
        return (c.Row(item.subject, field, c.Equals(expected), c.Polarity.ASSERTED,
                      'point', 'point', read_id),)

    category = replace(bgp.CATEGORY, name=name, fields=fields, key_domain=domain, decode=decode,
        kinds=(c.ClaimKind(name + '.present', (read_id,)),), rows=rows,
        preservation=c.PreservationSpec(c.Health('present', c.Equals(True)), None,
                                         lambda cell, count=None: name + ' subjects at read'))
    shape = set(parser(source))

    def schema(value):
        if not isinstance(value, Mapping) or set(value) != shape or not isinstance(value[table], Mapping):
            raise ValueError('invalid test category read shape')
        for subject, record in value[table].items():
            if not domain(subject) or not isinstance(record, Mapping):
                raise ValueError('invalid test category record')
            if field in record and not field_domain(record[field]):
                raise ValueError('invalid test category field')

    read = c.Read(read_id, bgp.CELL, 'show vrf detail' if case == 'vrf' else 'show etherchannel summary',
                  parser, True, key_domain=domain, schema=schema, enumerates=True)
    binding = c.Binding(name, IOS, (read,), (), {})
    monkeypatch.setitem(categories.REGISTRY, name, category)
    monkeypatch.setitem(bindings.REGISTRY, (name, IOS), binding)
    monkeypatch.setitem(bindings._READ_REGISTRY, (IOS, read_id, read.cell), read)
    item = Obligation('0000000000000001', 'ios-01', name + '.present', key,
                      cell=bgp.CELL, category=name)
    item = replace(item, rows=rows(item))
    monkeypatch.setattr(obligations, 'derive', lambda intents: [item])
    plan = planning.build_plan([probe_task(monkeypatch, 'ios-01', IOS)], HOSTVARS,
        sampling_policy=planning.SamplingPolicy(initial_delay=0), preservation_enabled=False)
    plan.run_id, plan.observation_started_at = 'parts-test', 0
    plan.preservation = {'enabled': False, 'started_monotonic': None, 'excluded': {}, 'subjects': []}
    assert not plan.problems
    return plan, lambda *args: source


def observed_case(monkeypatch, case):
    if case == 'bgp':
        payload = json.loads(raw('eos_bgp_summary_admin_down.json'))
        payload['vrfs']['default']['peers'][PEER]['peerStateIdleReason'] = 'FutureReason'
        return shutdown_run(json.dumps(payload))
    if case == 'ospf':
        install(monkeypatch, IOS)
        plan = plan_for(monkeypatch, IOS, ['GigabitEthernet2'], preservation=True)
        local = raw('ios_ospf_interface_dr.txt').replace('State DR', 'State NEWROLE')
        reader = lambda command, timeout: local if 'interface' in command else raw('ios_ospf_neighbor_detail_4d.txt')
    else:
        plan, reader = parser_plan(monkeypatch, case)
    clock = Clock()
    observed, _ = observing.observe_device('ios-01', packs.for_platform(IOS),
        [o.to_dict() for o in plan.obligations], reader, reads=plan.reads, policy=plan.sampling_policy,
        started_at=0, now=clock.now, sleep=clock.sleep, utcnow=lambda: '2026-10-06T00:00:00Z')
    sealed = {**plan.to_dict(), 'digest': plan.digest()}
    fragment = {'device': 'ios-01', 'plan_digest': plan.digest(),
                'observations': [o.to_dict() for o in observed]}
    return plan, sealed, fragment, observed


def live_decision(plan, observed):
    index = FactIndex(plan.reads, observed, plan.obligations)
    decision = verdict.decide(plan.obligations, index, [], coverage=plan.to_dict()['coverage'],
                              policy=plan.sampling_policy)
    report = preservation.evaluate(plan.preservation, plan.devices, index, plan.obligations, plan.sampling_policy)
    return preservation.apply(decision, report)


@pytest.mark.parametrize('case', ['ospf', 'vrf', 'lag', 'bgp'])
def test_real_partial_read_publishes_checks_and_enforces(monkeypatch, tmp_path, case):
    plan, sealed, fragment, observed = observed_case(monkeypatch, case)
    live = live_decision(plan, observed)
    stored = json.loads(json.dumps(fragment))
    replay = deciding.reconcile(sealed, [stored])
    assert 'EVIDENCE_UNAVAILABLE' in live.codes and 'INTEGRITY_FAILED' not in live.codes
    assert (replay.codes, replay.summary, replay.preservation) == (live.codes, live.summary, live.preservation)
    for observation in observed:
        for acquisition in observation.rounds:
            for part in getattr(acquisition.value, 'unreadable', ()):
                assert part.key in replay.summary and part.reason in replay.summary and part.closes in replay.summary
    expected_error = 'observation deadline expired' if case in {'ospf', 'bgp'} else None
    assert all(o.error == expected_error for o in observed)
    body, _ = deciding.build_body_and_counts(sealed, [stored])
    written = artifact.write(tmp_path, 'partial', replay, body, {})
    assert json.loads(written.path.read_text())['observations'] == body['observations']
    assert artifact.recomputed_result(replay, body)['summary'] == live.summary
    run = decided_run(tmp_path, monkeypatch, sealed, [stored])
    public = spool.read_document(run, 'verdict')
    assert public['failure_codes'] == list(live.codes) and public['summary'] == live.summary
    current = spool.ledger()
    checked = check(monkeypatch, run_dir=str(run.path), evidence=str(evidence_path(run)),
                    line=spool.evidence_line(current, current.head()))
    assert checked['converg_check'] == 'MATCH'
    with pytest.raises(AnsibleError, match='EVIDENCE_UNAVAILABLE') as refused:
        action(enforce_action, monkeypatch).run()
    assert live.summary in str(refused.value)


def test_parts_persisted_and_restored():
    parts = (c.Unreadable('z', frozenset({'b', 'a'}), 'unknown_word', 'word', 'capture', 'detail'),
             c.Unreadable('a', None, 'uncertified_name', 'name', 'capture'))
    acquisition = Acquisition(0, c.ParseResult({}, (*parts, parts[0])), {})
    wire = json.loads(json.dumps(acquisition.to_dict()))
    assert wire['parts'] == canonical_parts(parts)
    restored = Acquisition.from_dict(wire)
    assert set(restored.value.unreadable) == set(parts)
    assert restored.to_dict() == wire
    assert Acquisition(0, {}, {}).to_dict() == {'round': 0, 'value': {}, 'timing': {}}


@pytest.mark.parametrize('damage,rule', [
    ('key', 'parts-key-domain'), ('reason', 'parts-reason-declared'),
    ('fields', 'parts-fields-declared'), ('text', 'parts-text-limit'),
    ('duplicate', 'parts-duplicates'), ('order', 'parts-order'),
    ('unknown', 'parts-shape'), ('missing', 'parts-shape'),
    ('field_order', 'parts-fields-order'), ('field_duplicate', 'parts-fields-order'),
    ('field_empty', 'parts-fields-order'), ('field_type', 'parts-fields-order'),
    ('type', 'parts-types'), ('empty', 'parts-list'), ('list_type', 'parts-list'),
])
def test_parts_validator_refuses_before_anchoring(monkeypatch, damage, rule):
    _, sealed, fragment, _ = observed_case(monkeypatch, 'ospf')
    acquisition = fragment['observations'][0]['rounds'][0]
    part = acquisition['parts'][0]
    if damage == 'key':
        part['key'] = 'not an interface'
    elif damage == 'reason':
        part['reason'] = 'invented_reason'
    elif damage == 'fields':
        part['fields'] = ['invented_field']
    elif damage == 'text':
        part['text'] = 'x' * 201
    elif damage == 'duplicate':
        acquisition['parts'].append(deepcopy(part))
    elif damage == 'order':
        acquisition['parts'] = canonical_parts((c.Unreadable('GigabitEthernet3', None, 'unknown_word', 'x', 'y'),
                                               c.Unreadable('GigabitEthernet2', None, 'unknown_word', 'x', 'y')))[::-1]
    elif damage == 'unknown':
        part['extra'] = True
    elif damage == 'missing':
        del part['detail']
    elif damage.startswith('field_'):
        part['fields'] = {'field_order': ['state', 'local_role'], 'field_duplicate': ['state', 'state'],
                          'field_empty': [], 'field_type': [3]}[damage]
    elif damage == 'type':
        part['closes'] = False
    elif damage == 'empty':
        acquisition['parts'] = []
    else:
        acquisition['parts'] = {}
    body, _ = deciding.build_body_and_counts(sealed, [fragment])
    with pytest.raises(artifact.ArtifactError, match=rule):
        artifact._validate_body(body)
    result = deciding.reconcile(sealed, [fragment])
    assert 'INTEGRITY_FAILED' in result.codes and rule in result.summary


def test_refuted_subject_stays_refuted_and_forged_part_is_refused(monkeypatch, tmp_path):
    from test_fact_index import inputs, value
    current = value()
    current['neighbors']['10.100.0.2']['remote_as'] = 65099
    sealed, fragment, plan, observed = inputs(values=[current])
    item = next(o for o in plan.obligations if o.kind == bgp.NEIGHBOR_CONFIGURED)
    index = FactIndex(plan.reads, [observed], plan.obligations)
    fact = index.history(item)[0].family.get(item.subject)
    assert any(engine.evaluate_row(row, fact).status is c.RowStatus.REFUTED for row in item.rows)
    replay = deciding.reconcile(sealed, [json.loads(json.dumps(fragment))])
    assert 'STATE_MISMATCH' in replay.codes and 'EVIDENCE_UNAVAILABLE' not in replay.codes
    fragment['observations'][0]['rounds'][0]['parts'] = canonical_parts((
        c.Unreadable('10.100.0.2', frozenset({'remote_as'}), 'unknown_word', 'opaque', 'capture'),))
    result = deciding.reconcile(sealed, [fragment])
    assert 'INTEGRITY_FAILED' in result.codes and 'parts-reason-declared' in result.summary
    # Stored and anchored only after injecting the valid-shaped forgery.
    with pytest.raises(AnsibleError, match='INTEGRITY_FAILED: parts-reason-declared'):
        decided_run(tmp_path, monkeypatch, sealed, [fragment])
    run = spool.current_run()
    assert spool.read_anchored(run, observing.observation_document_name('ios-01'))['observations'] == fragment['observations']


def test_reason_declarations_pin_every_parser_read():
    from pathlib import Path

    from ansible_collections.converg.verify.plugins.plugin_utils.bindings import eos_lag, eos_vrf
    expected = json.loads((Path(__file__).parent / 'fixtures/part_reasons.json').read_text())
    assert {platform + '/' + read: sorted(reasons) for (platform, read), reasons in REASONS.items()} == expected
    for module in (ios_lag, eos_lag, ios_vrf, eos_vrf):
        assert all((module.PLATFORM.platform, read_id) in REASONS for read_id in module.PARSERS)
    assert set().union(*REASONS.values()) == {
        'uncertified_name', 'unknown_word', 'unmodelled_kind', 'unplaceable_line', 'session_state', 'cell_not_readable', 'slot_disagreement'}


@pytest.mark.parametrize('case', ['ospf', 'vrf', 'lag', 'bgp'])
def test_enforce_recomputes_forged_partial_pass(monkeypatch, tmp_path, case):
    from test_gate_replay import assert_refused

    _, sealed, fragment, _ = observed_case(monkeypatch, case)
    # This test isolates the intent claim from preservation's separate PASS guard.
    sealed['preservation'] = {'enabled': False, 'started_monotonic': None, 'excluded': {}, 'subjects': []}
    from test_deciding import seal
    sealed = seal(sealed)
    fragment['plan_digest'] = sealed['digest']
    run = decided_run(tmp_path, monkeypatch, sealed, [fragment])
    record = spool.read_document(run, 'verdict')
    record.update(status='PASS', failure_codes=[])
    intent = record['scope']['intent']
    intent['proven'] = list(intent['obligations'])
    for domain in intent['domains']:
        domain['proven'] = domain['obligations']
    intent['domain'] = verdict.render_domains(intent['domains'])
    record['summary'] = 'intent met; scope: ' + verdict.scope_text(record['scope'])
    seen = []
    original = deciding.reconcile

    def reconcile(*args, **kwargs):
        result = original(*args, **kwargs)
        seen.append(result)
        return result

    monkeypatch.setattr(deciding, 'reconcile', reconcile)
    assert_refused(run, record, monkeypatch)
    assert len(seen) == 1 and 'EVIDENCE_UNAVAILABLE' in seen[0].codes
    assert seen[0].summary == original(sealed, [fragment]).summary


def test_partial_read_keeps_later_reader_failure(monkeypatch):
    install(monkeypatch, IOS)
    plan = plan_for(monkeypatch, IOS, ['GigabitEthernet2'])
    clock = Clock()
    count = 0

    def reader(command, timeout):
        nonlocal count
        count += 1
        if count > 2:
            raise RuntimeError('connection lost after partial read')
        return (raw('ios_ospf_interface_dr.txt').replace('State DR', 'State NEWROLE')
                if 'interface' in command else raw('ios_ospf_neighbor_detail_4d.txt'))

    observed, _ = observing.observe_device('ios-01', packs.for_platform(IOS),
        [o.to_dict() for o in plan.obligations], reader, reads=plan.reads, policy=plan.sampling_policy,
        started_at=0, now=clock.now, sleep=clock.sleep)
    assert all('connection lost after partial read' in o.error for o in observed)
    restored = [Observation(**json.loads(json.dumps(o.to_dict()))) for o in observed]
    assert restored[0].rounds[0].value.unreadable == observed[0].rounds[0].value.unreadable
    assert [o.error for o in restored] == [o.error for o in observed]


def test_multiple_parts_keep_live_and_stored_summary_order(monkeypatch):
    from test_partial_reads import part, probe
    _, _, plan, _ = probe(monkeypatch, [part('untouched'), part(), part()])
    clock = Clock()
    observed, _ = observing.observe_device('ios-01', packs.for_platform(IOS),
        [o.to_dict() for o in plan.obligations], lambda *args: 'probe', reads=plan.reads,
        policy=plan.sampling_policy, now=clock.now, sleep=clock.sleep)
    live = live_decision(plan, observed)
    sealed = {**plan.to_dict(), 'digest': plan.digest()}
    fragment = {'device': 'ios-01', 'plan_digest': plan.digest(),
                'observations': [o.to_dict() for o in observed]}
    replay = deciding.reconcile(sealed, [json.loads(json.dumps(fragment))])
    assert replay.summary == live.summary
    assert len(fragment['observations'][0]['rounds'][0]['parts']) == 2
