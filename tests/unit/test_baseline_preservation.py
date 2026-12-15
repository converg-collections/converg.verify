"""Real capture series use a sealed baseline followed by renumbered observation rounds."""
from copy import deepcopy
from dataclasses import replace

import pytest
from ansible_collections.converg.verify.plugins.plugin_utils import (
    artifact,
    baseline,
    bindings,
    deciding,
    facts,
    obligations,
    preservation,
)
from ansible_collections.converg.verify.plugins.plugin_utils.records import (
    Observation,
    ReadInstance,
)
from ospf_set_gate import IOS, raw, reconcile
from test_baseline import document, planned


def captured(monkeypatch, group, numbers, *, key='10.100.255.2/GigabitEthernet5', named=False):
    names = [f'ios_ospf_neighbor_detail_{group}_{number}.txt' for number in numbers]
    _, plan, observed = reconcile(monkeypatch, IOS, ['GigabitEthernet5' if 'Ethernet2' in key else 'GigabitEthernet2'],
        raw('ios_ospf_interface_loopback_drother.txt'), [raw(name) for name in names],
        captured_names=names, preservation=True, interval=0.1, required=3)
    from ansible_collections.converg.verify.plugins.plugin_utils import categories
    from ansible_collections.converg.verify.plugins.plugin_utils import contract as c
    from ansible_collections.converg.verify.plugins.plugin_utils.categories.ospf import _scope_cell
    from test_record_age_history import FIELDS, decode, omega, rows

    # The scope text names the cell, as the product category's does, so replay finds this cell
    # among the several OSPF cells the bindings declare. The probe derives one adjacency claim
    # for each intent subject.
    category = replace(categories.get('ospf'), fields=FIELDS, decode=decode, rows=rows, omega=omega,
                       preservation=c.PreservationSpec(c.Health('state', c.Equals('FULL')), 'uptime',
                                                       lambda cell, count: 'OSPF adjacency' + _scope_cell(cell)))
    monkeypatch.setitem(categories.REGISTRY, 'ospf', category)
    plan.reads = [read for read in plan.reads if read.read_id == 'ospf.neighbor']
    observed = [record for record in observed if record.read == plan.reads[0].read]

    # The set gate patched derivation for its own claims; this probe derives its own.
    monkeypatch.setattr(obligations, 'derive', lambda intents: list(omega(intents)))

    def claim_on(subject_key):
        plan.intents = [c.AssertionSet('ospf', c.SubjectKey('ios-01', plan.reads[0].cell, subject_key), IOS, ())]
        plan.obligations = [replace(item, reads=(plan.reads[0].read,)) for item in obligations.sealed(plan.intents, 3)]

    claim_on('10.100.0.9/GigabitEthernet9')
    reads = baseline.read_set('ios-01', IOS)
    by_ref = {item.read: item for item in observed}
    before = []
    for read in reads:
        if read.read in by_ref:
            before.append(replace(by_ref[read.read], rounds=(by_ref[read.read].rounds[0],)).to_dict())
        else:
            before.append(Observation(read.read, 'ios-01', observed[0].pack, observed[0].pack_version,
                                      (), 'fixture read unavailable').to_dict())
    doc = {'device': 'ios-01', 'platform': IOS, 'reads': [item.to_dict() for item in reads], 'observations': before}
    ended = max(item['rounds'][0]['timing']['read_ended_monotonic'] for item in before if item['rounds'])
    plan.preservation['started_monotonic'] = ended + 0.5
    plan.observation_started_at = ended + 0.5
    if named:
        from ansible_collections.converg.verify.plugins.plugin_utils import categories
        from ansible_collections.converg.verify.plugins.plugin_utils import contract as c
        row = c.Row(c.SubjectKey('ios-01', plan.obligations[0].cell, key), 'state', c.Equals('FULL'),
                    c.Polarity.ASSERTED, 'stable', 'interval', 'ospf.neighbor / state', witness='uptime')
        category = categories.get('ospf')
        monkeypatch.setitem(categories.REGISTRY, 'ospf', replace(category, rows=lambda item: item.rows))
        claim_on(key)
        assert plan.obligations[0].rows == (row,)
        plan.preservation['subjects'] = [row.subject.to_dict()]
        plan.preservation['excluded'] = {'ios-01': [key]}
        plan.sampling_policy = replace(plan.sampling_policy, interval=2)
    plan.baseline = baseline.seal([doc], plan.devices, plan.preservation['started_monotonic'])
    assert 'rejected' not in plan.baseline['ios-01'], plan.baseline
    after = [replace(item, rounds=tuple(replace(acq, round=n) for n, acq in enumerate(item.rounds[1:]))) for item in observed]
    fragment = {'device': 'ios-01', 'plan_digest': plan.digest(), 'observations': [item.to_dict() for item in after]}
    sealed = {**plan.to_dict(), 'digest': plan.digest()}
    result = deciding.reconcile(sealed, [fragment], baseline=[doc])
    return result, sealed, [fragment, doc], key


@pytest.mark.parametrize('group,numbers,status,reason,key', [
    ('chain', (0, 1, 2, 3), 'PRESERVED', None, '10.100.255.2/GigabitEthernet5'),
    ('rebirth', (0, 1), 'REFUTED', None, '10.100.255.2/GigabitEthernet2'),
    ('young', (0, 1, 2, 3), 'UNKNOWN', 'baseline_link_undecidable', '10.100.255.2/GigabitEthernet2'),
    ('refute', (0, 1, 2), 'REFUTED', None, '10.100.255.2/GigabitEthernet5'),
])
def test_real_series(monkeypatch, group, numbers, status, reason, key):
    result, plan, fragments, _ = captured(monkeypatch, group, numbers, key=key)
    finding = next(item for item in result.preservation['findings'] if item['peer'] == key)
    assert finding['status'] == status, finding
    assert finding['exclusion_reason'] == reason
    assert 'baseline' in finding['evidence']
    if status == 'REFUTED':
        assert 'PRESERVATION_REFUTED' in result.codes
    if group == 'rebirth':
        assert 'between the baseline and round 0: the record was rebuilt' in finding['detail']
    if status == 'PRESERVED':
        assert finding['healthy_at_start'] == 'PROVEN'
        assert finding['evidence']['counter']['delta'] == 0
    body, _ = deciding.build_body_and_counts(plan, fragments)
    assert artifact.recomputed_result(result, body)['preservation'] == result.preservation


def test_named_rebuilt_record_never_licenses_baseline_interval(monkeypatch):
    result, _, _, _ = captured(monkeypatch, 'rebirth', (0, 1), key='10.100.255.2/GigabitEthernet2', named=True)
    assert all(item.evidence_scope != 'interval' for item in result.findings)
    assert result.status == 'FAIL'


def test_replay_checks_baseline_finding_against_document(monkeypatch):
    result, plan, fragments, _ = captured(monkeypatch, 'chain', (0, 1, 2, 3))
    body, _ = deciding.build_body_and_counts(plan, fragments)
    altered = deepcopy(result)
    altered.preservation['findings'][0]['evidence']['baseline']['fields']['state_changes'] += 1
    with pytest.raises(artifact.ArtifactError, match='baseline'):
        artifact.recomputed_result(altered, body)


def key_sets(before_present=True, after_present=True, *, named=False, healthy=True):
    doc = document()
    plan, fragment = planned(doc)
    baseline_record = next(item for item in doc['observations'] if item['read'] == plan.reads[0].read)
    if not before_present:
        baseline_record['rounds'][0]['value']['neighbors'] = {}
    if not after_present:
        fragment['observations'][0]['rounds'][0]['value']['neighbors'] = {}
    if not healthy and after_present:
        peer = fragment['observations'][0]['rounds'][0]['value']['neighbors']['10.100.0.2']
        peer.update(state='Idle', prefixes=None)
    if named:
        plan.preservation['excluded'] = {'ios-01': ['10.100.0.2']}
    plan.baseline = baseline.seal([doc], plan.devices, 2)
    fragment['plan_digest'] = plan.digest()
    sealed = {**plan.to_dict(), 'digest': plan.digest()}
    result = deciding.reconcile(sealed, [fragment], baseline=[doc])
    return result, sealed, [fragment, doc]


def test_deleted_out_of_band_refutes():
    result, _, _ = key_sets(after_present=False)
    finding, = result.preservation['findings']
    assert finding['status'] == 'REFUTED' and finding['claim'] == 'present_before_implies_present_after'
    assert 'PRESERVATION_REFUTED' in result.codes
    assert finding['healthy_at_start'] == 'PROVEN'


@pytest.mark.parametrize('healthy,status', [(True, 'REESTABLISHED'), (False, 'PRESERVED')])
def test_created_never_fails(healthy, status):
    result, _, _ = key_sets(before_present=False, healthy=healthy)
    finding, = result.preservation['findings']
    assert finding['status'] == status and finding['claim'] == 'created_during_window'
    assert finding['healthy_at_start'] == 'REFUTED'
    assert 'PRESERVATION_REFUTED' not in result.codes


def test_named_deletion_is_excluded():
    result, _, _ = key_sets(after_present=False, named=True)
    assert result.preservation['findings'] == []


def test_missing_baseline_names_the_play():
    assert 'converg.verify.baseline' in preservation.REASON_TEXT['baseline_missing']
    for reason in ('record_age_needs_baseline', 'deleted_out_of_band', 'vacuous_needs_history'):
        assert 'converg.verify.baseline' in preservation.REASON_TEXT[reason]


def test_fact_history_keeps_observation_round_numbers(monkeypatch):
    _, plan, fragments, _ = captured(monkeypatch, 'chain', (0, 1, 2, 3))
    from ansible_collections.converg.verify.plugins.plugin_utils.records import Obligation
    reads = [ReadInstance.from_dict(item) for item in plan['reads']]
    observations = [Observation(**item) for item in fragments[0]['observations']]
    before = fragments[1]
    items = [Obligation(**item) for item in plan['obligations']]
    index = facts.FactIndex(reads, observations, items,
                           baseline=[([ReadInstance.from_dict(item) for item in before['reads']],
                                      [Observation(**item) for item in before['observations']])])
    assert len(index.history(items[0])) == 3
    assert index.baseline(items[0]).family is not None
    assert [acq.round for acq in observations[0].rounds] == [0, 1, 2]


def synthetic(monkeypatch, *, kept=(), count=None, witness=True, vacuous=False, change=None, unreadable=False,
              sealed_baseline=True, at_baseline=None):
    from ansible_collections.converg.verify.plugins.plugin_utils import categories
    from ansible_collections.converg.verify.plugins.plugin_utils import contract as c
    from ansible_collections.converg.verify.plugins.plugin_utils.bindings import ios_bgp
    from ansible_collections.converg.verify.plugins.plugin_utils.categories import bgp, lag

    extra = tuple(field for field in lag.FIELDS if field.name in {'mode', 'actor_port_priority'})
    extra += (c.FactField('typed', c.Role.CONFIG, lambda value: type(value) in (bool, int), optional=True),)
    if count is not None:
        extra += (c.FactField('transitions', c.Role.COUNTER, lambda value: type(value) is int, refutes_stability=True),)
    if vacuous:
        extra += (c.FactField('uptime', c.Role.WITNESS, lambda value: isinstance(value, dict) or hasattr(value, 'keys')),)
    fields = (*bgp.FIELDS, *extra)
    mark_unreadable = unreadable
    def decode(device, values, cell, unreadable=None):
        family = bgp.decode(device, values, cell, unreadable)
        return replace(family, records=tuple(c.FactRecord(fact.subject, fields,
            {**fact.values, **{field.name: values['bgp.summary']['neighbors'][fact.subject.key][field.name] for field in extra}},
            frozenset({'mode'}) if mark_unreadable else frozenset(),
            {'mode': 'sources_disagree'} if mark_unreadable else {}) for fact in family.records))
    category = replace(bgp.CATEGORY, fields=fields, decode=decode,
                       preservation=replace(bgp.CATEGORY.preservation, kept=kept, witness='age' if witness else None))
    binding = bindings.get('bgp', IOS)
    read = replace(binding.reads[0], schema=lambda value: None,
                   witnesses=('age', 'uptime') if vacuous else binding.reads[0].witnesses)
    sources = binding.witnesses
    if vacuous:
        sources += (replace(ios_bgp.AGE, name='uptime', resets_on_leaving=False,
                            certified=tuple(replace(entry, when=None) for entry in ios_bgp.AGE.certified)),)
    monkeypatch.setitem(categories.REGISTRY, 'bgp', category)
    # This synthetic BGP/LAG counter binding intentionally has only a summary read;
    # declare its alternate proof contract explicitly, not as the real IOS binding.
    monkeypatch.setitem(bindings.REGISTRY, ('bgp', IOS),
                        replace(binding, reads=(read,), witnesses=sources, kind_reads={}, kind_fields={}))
    doc = document()
    plan, fragment = planned(doc)
    before = next(item for item in doc['observations'] if item['read'] == plan.reads[0].read)
    for record, number in ((before, 0), (fragment['observations'][0], 1)):
        peer = record['rounds'][0]['value']['neighbors']['10.100.0.2']
        peer.update(mode='active', actor_port_priority=32768, typed=0)
        if count is not None:
            peer['transitions'] = count[number]
        if vacuous:
            peer['uptime'] = ios_bgp._age('00:01:40' if number == 0 else '00:01:43', 'Established')
            peer['age'] = ios_bgp._age('never', 'Idle')
            peer.update(state='Idle', prefixes=None)
        if number == 0 and at_baseline:
            peer.update(at_baseline)
        if number == 1 and change:
            peer.update(change)
    if not sealed_baseline:
        fragment['plan_digest'] = plan.digest()
        sealed = {**plan.to_dict(), 'digest': plan.digest()}
        return deciding.reconcile(sealed, [fragment]), sealed, [fragment]
    plan.baseline = baseline.seal([doc], plan.devices, 2)
    assert 'rejected' not in plan.baseline['ios-01'], plan.baseline
    fragment['plan_digest'] = plan.digest()
    sealed = {**plan.to_dict(), 'digest': plan.digest()}
    result = deciding.reconcile(sealed, [fragment], baseline=[doc])
    return result, sealed, [fragment, doc]


@pytest.mark.parametrize('change,status', [(None, 'KEPT'), ({'mode': 'passive'}, 'REFUTED'), ({'typed': False}, 'REFUTED')])
def test_kept_fields_compare_type_strictly(monkeypatch, change, status):
    result, plan, fragments = synthetic(monkeypatch, kept=('mode', 'actor_port_priority', 'typed'), change=change)
    finding, = result.preservation['findings']
    assert finding['status'] == status
    assert finding['evidence_scope'] == 'endpoints'
    assert finding['evidence']['fields']['mode']['baseline'] == 'active'
    assert ('PRESERVATION_REFUTED' in result.codes) is (status == 'REFUTED')
    body, _ = deciding.build_body_and_counts(plan, fragments)
    assert artifact.recomputed_result(result, body)['preservation'] == result.preservation


def test_kept_unreadable_carries_field_reason(monkeypatch):
    result, _, _ = synthetic(monkeypatch, kept=('mode',), unreadable=True)
    finding, = result.preservation['findings']
    assert finding['status'] == 'UNKNOWN' and finding['exclusion_reason'] == 'health_field_unreadable'
    assert 'mode (sources_disagree)' in finding['detail']


def test_kept_is_not_preserved(monkeypatch):
    result, _, _ = synthetic(monkeypatch, kept=('mode',))
    result.preservation['findings'][0]['status'] = 'PRESERVED'
    result.preservation['counts'].update(kept=0, preserved=1)
    with pytest.raises(ValueError, match='scope|endpoint'):
        preservation.validate_result(result.preservation, result.status, result.codes)


def test_counter_equal_needs_incarnation(monkeypatch):
    result, _, _ = synthetic(monkeypatch, count=(6, 6), witness=False)
    finding, = result.preservation['findings']
    assert finding['status'] == 'UNKNOWN'
    assert finding['exclusion_reason'] == 'baseline_link_undecidable'
    assert finding['evidence']['counter'] is None


@pytest.mark.parametrize('counts,status,reason', [((6, 7), 'REFUTED', None), ((6, 5), 'UNKNOWN', 'counter_reset_in_window')])
def test_counter_delta_starts_at_baseline(monkeypatch, counts, status, reason):
    result, _, _ = synthetic(monkeypatch, count=counts, witness=False)
    finding, = result.preservation['findings']
    assert finding['status'] == status and finding['exclusion_reason'] == reason
    assert finding['evidence']['counter']['reads'] == ['baseline', 0]


def test_vacuous_with_linked_incarnation_and_equal_counter(monkeypatch):
    result, plan, fragments = synthetic(monkeypatch, count=(6, 6), vacuous=True)
    finding, = result.preservation['findings']
    assert finding['status'] == 'PRESERVED', finding
    assert finding['healthy_at_start'] == 'REFUTED'
    assert finding['evidence']['counter']['delta'] == 0
    body, _ = deciding.build_body_and_counts(plan, fragments)
    assert artifact.recomputed_result(result, body)['preservation'] == result.preservation


def test_both_ends_without_witness_claim_only_endpoints(monkeypatch):
    result, plan, fragments = synthetic(monkeypatch, witness=False)
    finding, = result.preservation['findings']
    assert finding['status'] == 'HEALTHY_AT_BOTH_ENDS' and finding['evidence_scope'] == 'endpoints'
    assert result.preservation['counts']['healthy_at_both_ends'] == 1
    assert 'continuity across the window not claimed' in result.summary
    body, _ = deciding.build_body_and_counts(plan, fragments)
    assert artifact.recomputed_result(result, body)['preservation'] == result.preservation


def test_named_broken_chain_cannot_borrow_baseline_span(monkeypatch):
    result, _, _, _ = captured(monkeypatch, 'young', (0, 1, 2, 3), key='10.100.255.2/GigabitEthernet2', named=True)
    assert all(item.evidence_scope != 'interval' for item in result.findings)


def test_late_baseline_cannot_start_a_chain(monkeypatch):
    result, plan, fragments, key = captured(monkeypatch, 'chain', (0, 1, 2, 3))
    from test_deciding import seal
    doc = fragments[1]
    plan['preservation']['started_monotonic'] = 19
    plan['baseline'] = baseline.seal([doc], plan['devices'], 19)
    assert plan['baseline']['ios-01'] == {'rejected': 'baseline_after_first_mutation'}
    seal(plan)
    fragments[0]['plan_digest'] = plan['digest']
    result = deciding.reconcile(plan, [fragments[0]], baseline=[doc])
    finding = next(item for item in result.preservation['findings'] if item['peer'] == key)
    assert finding['status'] != 'PRESERVED'


def test_named_intact_chain_is_licensed_from_the_baseline(monkeypatch):
    result, _, _, key = captured(monkeypatch, 'chain', (0, 1, 2, 3), named=True)
    finding, = result.findings
    assert finding.evidence_scope == 'interval', finding
    assert f'{key}: held from the baseline to read 2' in finding.detail


def test_kept_never_hides_a_counter_increase(monkeypatch):
    result, plan, fragments = synthetic(monkeypatch, kept=('mode',), count=(6, 7), witness=False)
    finding, = result.preservation['findings']
    assert finding['status'] == 'REFUTED', finding
    assert finding['claim'] == 'no_in_window_transition_to_unhealthy_and_no_in_window_rebirth'
    assert 'PRESERVATION_REFUTED' in result.codes
    body, _ = deciding.build_body_and_counts(plan, fragments)
    assert artifact.recomputed_result(result, body)['preservation'] == result.preservation


def test_kept_without_baseline_keeps_health_and_names_the_play(monkeypatch):
    result, _, _ = synthetic(monkeypatch, kept=('mode',), sealed_baseline=False)
    finding, = result.preservation['findings']
    assert finding['status'] not in {'KEPT', 'REFUTED'}
    assert 'baseline' not in finding['evidence']
    assert 'Kept configuration fields are not compared: no baseline; add the converg.verify.baseline play' in finding['detail']
    preservation.validate_result(result.preservation, result.status, result.codes)


def test_unhealthy_baseline_with_healthy_read_stays_a_point_claim(monkeypatch):
    from ansible_collections.converg.verify.plugins.plugin_utils.bindings import ios_bgp

    idle = {'state': 'Idle', 'prefixes': None, 'age': ios_bgp._age('never', 'Idle')}
    result, plan, fragments = synthetic(monkeypatch, at_baseline=idle, change={
        'state': 'Established', 'prefixes': 3, 'age': ios_bgp._age('3w0d', 'Established')})
    assert 'INTEGRITY_FAILED' not in result.codes, result.summary
    finding, = result.preservation['findings']
    assert finding['status'] == 'HEALTHY_AT_READ' and finding['healthy_at_start'] == 'UNKNOWN'
    assert finding['evidence']['baseline']['state'] == 'Idle'
    body, _ = deciding.build_body_and_counts(plan, fragments)
    assert artifact.recomputed_result(result, body)['preservation'] == result.preservation


def test_deletion_coverage_stays_one_safe_line_on_a_large_fleet():
    devices = sorted(f'leaf-{index:03d}.' + '.'.join(['segment-ab'] * 10) + '.example' for index in range(50))
    assert all(len(device) <= 128 for device in devices)
    from ansible_collections.converg.verify.plugins.plugin_utils.categories import bgp
    compared = {(device, 'bgp', bgp.CELL) for device in devices[:10]}
    text = preservation._deletion_coverage(devices, set(devices[:10]), compared, set())
    assert 'deletions covered on ' in text and 'and 7 more (baseline)' in text
    assert 'and 37 more: no baseline; add the converg.verify.baseline play before the first change' in text
    assert artifact._safe_message(text, 'preservation.open.detail') == text


@pytest.mark.parametrize('baseline_source', ['configuration', 'empty-summary'])
def test_deletion_coverage_needs_the_same_enumeration_at_both_ends(baseline_source):
    from ansible_collections.converg.verify.plugins.plugin_utils.categories import bgp
    from test_baseline import FIXTURES

    plan, fragment = planned(document())
    def reader(command, timeout):
        if baseline_source == 'configuration' and command == 'show running-config | section ^router bgp':
            return (FIXTURES / 'bgp_config/ios_no_default_ipv4.txt').read_text()
        if baseline_source == 'empty-summary' and command == 'show bgp ipv4 unicast summary':
            text = (FIXTURES / 'ios_bgp_summary_established.txt').read_text()
            return text[:text.index('10.100.0.2 ')]
        raise RuntimeError('fixture read unavailable')

    doc = baseline.collect('ios-01', IOS, reader, now=lambda: 1)
    assert sum(not obs['error'] for obs in doc['observations']) == 1
    eos = document('eos')
    second, eos_fragment = planned(eos)
    plan.devices.extend(second.devices)
    plan.packs.update(second.packs)
    plan.reads.extend(second.reads)
    plan.intents.extend(second.intents)
    plan.obligations.extend(second.obligations)
    plan.baseline = baseline.seal([doc, eos], plan.devices, 2)
    sealed = {**plan.to_dict(), 'digest': plan.digest()}
    for current in (fragment, eos_fragment):
        current['plan_digest'] = sealed['digest']
    result = deciding.reconcile(sealed, [fragment, eos_fragment], baseline=[doc, eos])
    assert result.preservation is not None, result.summary
    detail = result.preservation['open'][0]['detail']
    if baseline_source == 'empty-summary':
        assert 'deletions covered on eos-01, ios-01' in detail
    else:
        assert 'deletions unchecked for bgp' in detail and 'on ios-01' in detail
        assert 'deletions compared for 1 other population' in detail
        assert any(f['status'] == 'UNKNOWN' and f['peer'] is None and f['category'] == 'bgp'
                   and all(f[k] == v for k, v in bgp.CELL.dimensions) for f in result.preservation['findings'])
    body, _ = deciding.build_body_and_counts(sealed, [fragment, eos_fragment, doc, eos])
    assert artifact.recomputed_result(result, body)['preservation'] == result.preservation


def test_partial_deletion_summary_names_the_unchecked_population():
    from ansible_collections.converg.verify.plugins.plugin_utils.categories import bgp
    checked = {('ios-01', 'bgp', bgp.CELL)}
    other_vrf = type(bgp.CELL).from_dict({**bgp.CELL.to_dict(), 'vrf': 'blue'})
    unchecked = {('ios-01', 'bgp', other_vrf)}
    detail = preservation._deletion_coverage(['ios-01'], {'ios-01'}, checked, unchecked)
    assert 'deletions unchecked for bgp' in detail and 'vrf=blue' in detail
    assert 'deletions compared for 1' in detail and 'deletions covered on ios-01' not in detail
