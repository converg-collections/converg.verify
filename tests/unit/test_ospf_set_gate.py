"""OSPF set claims use real readers and reconciliation, without artifact publication."""
import json
from dataclasses import replace

import pytest
from ansible_collections.converg.verify.plugins.plugin_utils import bindings
from ansible_collections.converg.verify.plugins.plugin_utils import contract as c
from ansible_collections.converg.verify.plugins.plugin_utils.records import _plain
from ospf_set_gate import EOS, IOS, install, plan_for, raw, reconcile
from read_fixtures import timing

FULL = {
    IOS: ('GigabitEthernet2', 'ios_ospf_interface_dr.txt', 'ios_ospf_neighbor_detail_4d.txt'),
    EOS: ('Ethernet1', 'eos_ospf_interface_bdr.json', 'eos_ospf_neighbor_detail_device_order.json'),
}


def full_run(monkeypatch, platform=IOS, **options):
    interface, local, peer = FULL[platform]
    count = options.pop('count', 3)
    return reconcile(monkeypatch, platform, [interface], raw(local), [raw(peer)]*count, **options)


@pytest.mark.parametrize('platform', [IOS, EOS])
def test_full_capture_proves_at_sampled_points(monkeypatch, platform):
    result, plan, _ = full_run(monkeypatch, platform)
    assert result.status == 'PASS'
    assert all((finding.evidence_basis, finding.evidence_scope) == ('samples', 'points') for finding in result.findings)
    assert len(plan.reads) == 2 and len(plan.obligations[0].reads) == 2


def test_ios_four_real_reads_do_not_bridge_a_refuting_role(monkeypatch):
    names = [f'ios_ospf_neighbor_detail_chain_{n}.txt' for n in range(4)]
    result, _, _ = reconcile(monkeypatch, IOS, ['GigabitEthernet5'],
        raw('ios_ospf_interface_loopback_drother.txt'), [raw(name) for name in names], captured_names=names)
    # The second retained capture has DR=BDR=0 for its 2WAY member. Its role is
    # None, so the strict FULL alternative refutes and only two later reads hold.
    assert result.status == 'FAIL' and result.codes == ['CONVERGENCE_TIMEOUT']
    assert result.findings[0].evidence_scope != 'interval'
    assert 'prove 2' in result.summary


def test_ios_linked_holding_reads_prove_the_whole_drother_set(monkeypatch):
    # A separate retained history, never a filter applied to the four-read case.
    names = [f'ios_ospf_neighbor_detail_chain_{n}.txt' for n in (0, 2, 3)]
    result, _, _ = reconcile(monkeypatch, IOS, ['GigabitEthernet5'],
        raw('ios_ospf_interface_loopback_drother.txt'), [raw(name) for name in names], captured_names=names)
    assert result.status == 'PASS'
    finding = result.findings[0]
    assert (finding.evidence_basis, finding.evidence_scope) == ('record_age', 'interval')
    assert '17.8 s' in finding.detail
    assert 'alternative 0' in finding.detail and 'alternative 1' in finding.detail
    assert '10.100.255.3/GigabitEthernet5' in finding.detail


@pytest.mark.parametrize('count', [1, 2])
def test_original_record_age_prefix_cases_fail_as_sets(monkeypatch, count):
    names = [f'ios_ospf_neighbor_detail_chain_{n}.txt' for n in range(count)]
    result, _, _ = reconcile(monkeypatch, IOS, ['GigabitEthernet5'],
        raw('ios_ospf_interface_loopback_drother.txt'), [raw(name) for name in names], captured_names=names)
    assert result.status == 'FAIL'
    assert result.findings[0].evidence_scope != 'interval'


@pytest.mark.parametrize('platform,interface,local,peer', [
    (IOS, 'GigabitEthernet5', 'ios_ospf_interface_loopback_drother.txt',
     'ios_ospf_neighbor_detail_2way_drother.txt'),
    (EOS, 'Ethernet1', 'eos_ospf_interface_drother.json', 'eos_ospf_neighbor_detail_2ways.json'),
])
def test_drother_pair_proves_at_points(monkeypatch, platform, interface, local, peer):
    result, _, _ = reconcile(monkeypatch, platform, [interface], raw(local), [raw(peer)]*3)
    assert result.status == 'PASS' and result.findings[0].evidence_scope == 'points'
    assert 'alternative 0' in result.findings[0].detail


@pytest.mark.parametrize('platform,local,peer,interface', [
    (IOS, 'ios_ospf_interface_loopback_drother.txt', 'ios_ospf_neighbor_detail_exstart.txt', 'GigabitEthernet5'),
    (EOS, 'eos_ospf_interface_bdr.json', 'eos_ospf_neighbor_detail_init.json', 'Ethernet1'),
    (EOS, 'eos_ospf_interface_loopback_dr.json', 'eos_ospf_neighbor_detail_exchstart.json', 'Ethernet4'),
])
def test_transitional_capture_at_deadline_times_out(monkeypatch, platform, local, peer, interface):
    result, _, _ = reconcile(monkeypatch, platform, [interface], raw(local), [raw(peer)]*3, deadline=True)
    assert result.status == 'FAIL' and result.codes == ['CONVERGENCE_TIMEOUT']


@pytest.mark.parametrize('platform', [IOS, EOS])
def test_empty_set_never_proves_through_reconcile(monkeypatch, platform):
    interface, local, _ = FULL[platform]
    # SYNTHETIC interface counts agree with the committed empty neighbor capture.
    if platform == IOS:
        local_raw = raw(local).replace('Neighbor Count is 1, Adjacent neighbor count is 1',
                                       'Neighbor Count is 0, Adjacent neighbor count is 0')
        local_raw = ''.join(line for line in local_raw.splitlines(keepends=True)
                            if not line.lstrip().startswith('Adjacent with neighbor '))
        peer = raw('ios_ospf_neighbor_detail_absent.txt')
    else:
        payload = json.loads(raw(local))
        payload['vrfs']['default']['instList']['1']['interfaces'][interface]['neighborCount'] = 0
        local_raw, peer = json.dumps(payload), raw('eos_ospf_neighbor_absent.json')
    result, _, _ = reconcile(monkeypatch, platform, [interface], local_raw, [peer]*3)
    assert result.status == 'FAIL' and result.codes == ['CONVERGENCE_TIMEOUT']


def test_each_intent_scope_has_its_own_result(monkeypatch):
    result, plan, _ = reconcile(monkeypatch, IOS, ['GigabitEthernet2', 'GigabitEthernet5'],
        raw(FULL[IOS][1]), [raw(FULL[IOS][2])]*3)
    assert result.status == 'FAIL' and result.codes == ['CONVERGENCE_TIMEOUT']
    assert result.scope['intent']['proven'] == [plan.obligations[0].obligation_id]
    assert result.findings[1].status == 'failed'


def test_parser_refuses_duplicate_neighbor_through_reconcile(monkeypatch):
    peer = raw(FULL[IOS][2])
    result, _, _ = reconcile(monkeypatch, IOS, ['GigabitEthernet2'], raw(FULL[IOS][1]), [peer+peer]*3)
    assert result.status == 'FAIL' and result.codes == ['OBSERVATION_FAILED']
    assert 'duplicate neighbor' in result.summary


def test_family_duplicate_is_a_decode_integrity_failure(monkeypatch):
    from ospf_set_gate import CATEGORY
    original = CATEGORY.decode

    def duplicated(*args, **kwargs):
        family = original(*args, **kwargs)
        return c.FamilyFacts((*family.records, family.records[0]))

    # A decoder duplicate, not a raw duplicate already erased by a parser dict.
    monkeypatch.setattr('ospf_set_gate.CATEGORY', replace(CATEGORY, decode=duplicated))
    result, _, _ = full_run(monkeypatch)
    assert result.status == 'FAIL' and result.codes == ['INTEGRITY_FAILED']
    assert 'duplicate subject 10.100.255.2/GigabitEthernet2' in result.summary


def test_parser_fails_closed_on_truncated_tail_through_reconcile(monkeypatch):
    # SYNTHETIC: remove the final required line from the committed detail block.
    peer = raw(FULL[IOS][2]).rstrip().rsplit('\n', 1)[0]+'\n'
    result, _, _ = reconcile(monkeypatch, IOS, ['GigabitEthernet2'], raw(FULL[IOS][1]), [peer]*3)
    assert result.status == 'FAIL' and result.codes == ['OBSERVATION_FAILED']
    assert 'truncated' in result.summary


def test_two_way_on_a_dr_link_refutes_in_scope(monkeypatch):
    peer = raw(FULL[IOS][2]).replace('State is FULL', 'State is 2WAY')
    result, _, _ = reconcile(monkeypatch, IOS, ['GigabitEthernet2'], raw(FULL[IOS][1]), [peer]*3)
    assert result.status == 'FAIL' and 'CONVERGENCE_TIMEOUT' in result.codes
    assert result.scope['intent']['proven'] == []


def test_unknown_role_is_unavailable_inside_the_set(monkeypatch):
    payload = json.loads(raw(FULL[EOS][2]))
    payload['vrfs']['default']['instList']['1']['ospfNeighborEntries'][0]['drState'] = 'new-role-word'
    result, _, _ = reconcile(monkeypatch, EOS, ['Ethernet1'], raw(FULL[EOS][1]), [json.dumps(payload)]*3)
    assert result.status == 'FAIL' and result.codes == ['EVIDENCE_UNAVAILABLE']
    assert 'unreadable (unknown_word)' in result.summary


@pytest.mark.parametrize('field', ['interface', 'area'])
def test_unreadable_scope_field_stays_in_scope(monkeypatch, field):
    def part(observed):
        neighbor = observed[1]
        rounds = []
        for acquisition in neighbor.rounds:
            key = next(iter(acquisition.value))
            unreadable = c.Unreadable(key, frozenset({field}), 'unknown_word', 'synthetic unreadable scope', 'capture')
            rounds.append(replace(acquisition, value=c.ParseResult(_plain(acquisition.value), (unreadable,))))
        return [observed[0], replace(neighbor, rounds=tuple(rounds))]
    result, _, _ = full_run(monkeypatch, edit_observations=part)
    assert result.status == 'FAIL' and 'EVIDENCE_UNAVAILABLE' in result.codes
    assert result.scope['intent']['proven'] == []
    assert 'scope_undetermined' in result.summary and '10.100.255.2/GigabitEthernet2' in result.summary


@pytest.mark.parametrize('platform', [IOS, EOS])
def test_both_required_reads_must_be_declared(monkeypatch, platform):
    binding = install(monkeypatch, platform)
    monkeypatch.setitem(bindings.REGISTRY, ('ospf', platform), replace(binding, reads=tuple(read for read in binding.reads if read.read_id != 'ospf.interface')))
    plan = plan_for(monkeypatch, platform, [FULL[platform][0]])
    assert plan.problems and all(code == 'INTEGRITY_FAILED' for code, _ in plan.problems)
    assert not plan.reads and not plan.obligations[0].reads
    assert 'ospf.interface' in plan.problems[0][1]


def _brackets(observed, first, second):
    return [replace(observation, rounds=(replace(observation.rounds[0], value=c.ParseResult(_plain(observation.rounds[0].value), observation.rounds[0].value.unreadable), timing=timing(*bracket)),))
            for observation, bracket in zip(observed, (first, second))]


def test_round_span_bound_is_independent_of_the_schedule(monkeypatch):
    result, _, _ = full_run(monkeypatch, count=1, required=1,
        edit_observations=lambda observed: _brackets(observed, (20, 21), (79, 80.01)))
    assert result.status == 'FAIL' and result.codes == ['INTEGRITY_FAILED']
    assert 'span exceeds the read budget' in result.summary
    result, _, _ = full_run(monkeypatch, count=1, required=1,
        edit_observations=lambda observed: _brackets(observed, (20, 21), (79, 80)))
    assert result.status == 'PASS'


def test_ten_minute_displaced_interface_read_is_refused(monkeypatch):
    result, _, _ = full_run(monkeypatch, count=1, required=1,
        edit_observations=lambda observed: _brackets(observed, (620, 621), (20, 21)))
    assert result.status == 'FAIL' and result.codes == ['INTEGRITY_FAILED']
    assert 'span exceeds the read budget' in result.summary


def test_round_reads_are_sequential_in_sealed_order(monkeypatch):
    result, _, _ = full_run(monkeypatch, count=1, required=1,
        edit_observations=lambda observed: _brackets(observed, (20, 21), (20.9, 22)))
    assert result.status == 'FAIL' and result.codes == ['INTEGRITY_FAILED']
    assert 'not sequential' in result.summary
    result, _, _ = full_run(monkeypatch, count=1, required=1,
        edit_observations=lambda observed: _brackets(observed, (20, 21), (21, 22)))
    assert result.status == 'PASS'


def test_set_scope_names_members_for_preservation(monkeypatch):
    names = [f'ios_ospf_neighbor_detail_chain_{n}.txt' for n in (0, 2, 3)]
    result, _, observed = reconcile(monkeypatch, IOS, ['GigabitEthernet5'],
        raw('ios_ospf_interface_loopback_drother.txt'), [raw(name) for name in names],
        captured_names=names, preservation=True)
    assert result.status == 'PASS'
    findings = result.preservation['findings']
    assert len(findings) == 1 and findings[0]['peer'] == '10.100.255.2/GigabitEthernet2'
    assert findings[0]['status'] == 'HEALTHY_AT_READ'
    assert findings[0]['exclusion_reason'] is None
    assert 'record age needs a pre-change read' in findings[0]['detail']
    assert findings[0]['evidence']['read_timing'] == dict(observed[1].rounds[-1].timing)


def test_eos_survivor_names_its_uncertified_clock_basis(monkeypatch):
    result, _, _ = reconcile(monkeypatch, EOS, ['Ethernet4'], raw('eos_ospf_interface_loopback_dr.json'),
        [raw('eos_ospf_neighbor_detail_bdr_drother.json')]*3, preservation=True)
    assert result.status == 'PASS'
    assert result.preservation['findings']
    assert all(finding['status'] == 'HEALTHY_AT_READ' and 'the EOS clock basis is uncertified' in finding['detail']
               for finding in result.preservation['findings'])


def test_schedule_valid_counter_refutation_in_set_span(monkeypatch):
    names = [f'ios_ospf_neighbor_detail_refute_{n}.txt' for n in range(3)]
    result, _, _ = reconcile(monkeypatch, IOS, ['GigabitEthernet5'],
        raw('ios_ospf_interface_loopback_drother.txt'), [raw(name) for name in names], captured_names=names)
    assert result.status == 'FAIL' and 'CONVERGENCE_TIMEOUT' in result.codes
    assert result.scope['intent']['proven'] == []
    # The final 2WAY/unknown-role member also refutes; summary keeps that row detail.


def test_day_boundary_capture_reaches_sampled_points(monkeypatch):
    result, _, _ = reconcile(monkeypatch, IOS, ['GigabitEthernet2'], raw(FULL[IOS][1]),
                             [raw('ios_ospf_neighbor_detail_1d.txt')]*3)
    assert result.status == 'PASS' and result.findings[0].evidence_scope == 'points'


def test_equal_counter_rebirth_refutes_the_set(monkeypatch):
    names = [f'ios_ospf_neighbor_detail_rebirth_{n}.txt' for n in range(2)]
    local = [raw('ios_ospf_interface_loopback_drother.txt'), raw(FULL[IOS][1])]
    result, _, _ = reconcile(monkeypatch, IOS, ['GigabitEthernet2'], local,
                             [raw(name) for name in names], captured_names=names, interval=4)
    assert result.status == 'FAIL' and 'STATE_MISMATCH' in result.codes
    assert 'rebuilt' in result.summary


def test_set_interval_recovers_after_an_earlier_refuting_pair(monkeypatch):
    names = ['ios_ospf_neighbor_detail_refute_0.txt',
             *(f'ios_ospf_neighbor_detail_chain_{n}.txt' for n in (0, 2, 3))]
    result, _, _ = reconcile(monkeypatch, IOS, ['GigabitEthernet5'],
        raw('ios_ospf_interface_loopback_drother.txt'), [raw(name) for name in names], captured_names=names)
    assert result.status == 'PASS' and result.findings[0].evidence_scope == 'interval'
    assert 'read 1 to read 3' in result.findings[0].detail


def test_eos_parser_refuses_duplicate_neighbor_through_reconcile(monkeypatch):
    payload = json.loads(raw(FULL[EOS][2]))
    entries = payload['vrfs']['default']['instList']['1']['ospfNeighborEntries']
    entries.append(entries[0].copy())
    result, _, _ = reconcile(monkeypatch, EOS, ['Ethernet1'], raw(FULL[EOS][1]),
                             [json.dumps(payload)] * 3)
    assert result.status == 'FAIL' and result.codes == ['OBSERVATION_FAILED']
    assert 'duplicate neighbor' in result.summary


def test_interface_part_marks_its_members(monkeypatch):
    from ansible_collections.converg.verify.plugins.plugin_utils import engine
    from ansible_collections.converg.verify.plugins.plugin_utils.facts import FactIndex
    from ospf_set_gate import rows

    local = raw(FULL[IOS][1]).replace('State DR', 'State NEWROLE')
    result, plan, observed = reconcile(monkeypatch, IOS, ['GigabitEthernet2'], local,
                                      [raw(FULL[IOS][2])] * 3)
    assert result.status == 'FAIL' and result.codes == ['EVIDENCE_UNAVAILABLE']
    assert '10.100.255.2/GigabitEthernet2' in result.summary
    assert 'unreadable (unknown_word)' in result.summary
    assert 'ospf.interface on ios-01: GigabitEthernet2 unreadable' in result.summary
    assert 'NEWROLE' not in result.summary and 'unknown_word' in result.summary and result.scope['intent']['proven'] == []
    index = FactIndex(plan.reads, observed, plan.obligations)
    entry = index.history(plan.obligations[0])[-1]
    assert entry.error is None
    fact = entry.family.records[0]
    assert {'local_role', 'pair_role'} <= fact.unreadable
    # The joined part cannot make an independently readable neighbor state unknown.
    point = replace(rows(plan.obligations[0])[0].for_subject(fact.subject),
                    expected=c.Equals('FULL'), temporal='point', ceiling='point', witness=None)
    assert engine.evaluate_row(point, fact).status is c.RowStatus.PROVEN


def test_interface_area_part_leaves_scope_undetermined(monkeypatch):
    # SYNTHETIC: the Internet Address line retains its claim but loses the area value.
    local = raw(FULL[IOS][1]).replace('Area 0', 'Area')
    result, _, _ = reconcile(monkeypatch, IOS, ['GigabitEthernet2'], local,
                             [raw(FULL[IOS][2])] * 3)
    assert result.status == 'FAIL' and result.codes == ['EVIDENCE_UNAVAILABLE', 'CONVERGENCE_TIMEOUT']
    assert 'scope_undetermined' in result.summary
    assert '10.100.255.2/GigabitEthernet2' in result.summary
    assert result.scope['intent']['proven'] == []


def test_consumed_read_requires_a_part_aware_decoder_at_import(monkeypatch):
    import runpy

    from ansible_collections.converg.verify.plugins.plugin_utils import categories
    from ansible_collections.converg.verify.plugins.plugin_utils.bindings import (
        ios_ospf,
        ospf_fields,
    )
    from ospf_set_gate import CATEGORY

    binding = install(monkeypatch, IOS)
    category = replace(CATEGORY, decode=lambda device, values, cell: c.FamilyFacts(()))
    monkeypatch.setitem(categories.REGISTRY, 'ospf', category)
    binding = replace(binding, reads=(replace(binding.reads[0], key_domain=ospf_fields.is_interface_key), *binding.reads[1:]))
    monkeypatch.setattr(ios_ospf, 'BINDING', binding)
    with pytest.raises(ValueError, match='ospf consumes ospf.interface but its decoder does not accept parts'):
        runpy.run_path(bindings.__file__)


@pytest.mark.parametrize('field', ['area', 'local_role'])
def test_missing_join_field_without_a_part_is_a_decode_error(monkeypatch, field):
    def missing(observed):
        interface = observed[0]
        rounds = []
        for acquisition in interface.rounds:
            value = _plain(acquisition.value)
            value['GigabitEthernet2'].pop(field)
            rounds.append(replace(acquisition, value=c.ParseResult(value, ())))
        return [replace(interface, rounds=tuple(rounds)), observed[1]]
    result, _, _ = full_run(monkeypatch, edit_observations=missing)
    assert result.status == 'FAIL' and result.codes == ['INTEGRITY_FAILED']
    assert f'lacks {field} without a part' in result.summary


def test_unmatched_interface_part_is_reported_without_inventing_a_member(monkeypatch):
    local = raw(FULL[IOS][1]).replace('State DR', 'State NEWROLE')
    local = local.replace('Neighbor Count is 1, Adjacent neighbor count is 1',
                          'Neighbor Count is 0, Adjacent neighbor count is 0')
    local = ''.join(line for line in local.splitlines(keepends=True)
                    if not line.lstrip().startswith('Adjacent with neighbor '))
    result, _, _ = reconcile(monkeypatch, IOS, ['GigabitEthernet2'], local,
                             [raw('ios_ospf_neighbor_detail_absent.txt')] * 3)
    assert result.status == 'FAIL' and result.codes == ['CONVERGENCE_TIMEOUT']
    assert 'ospf.interface on ios-01: GigabitEthernet2 unreadable' in result.summary
    assert 'NEWROLE' not in result.summary and 'unknown_word' in result.summary


@pytest.mark.parametrize('hidden', ['state', 'counter', 'membership'])
@pytest.mark.parametrize('resetting', [False, True])
def test_set_interval_keeps_members_from_every_retained_read(monkeypatch, hidden, resetting):
    names = [f'ios_ospf_neighbor_detail_chain_{n}.txt' for n in (0, 2, 3)]

    def changing(observed):
        neighbor = observed[1]
        rounds = []
        key = '10.100.255.3/GigabitEthernet5'
        for number, acquisition in enumerate(neighbor.rounds):
            value = _plain(acquisition.value)
            if hidden == 'state' and number == 0:
                value[key]['state'] = 'EXSTART'
            if hidden == 'counter':
                value[key]['state'] = 'FULL'
                value[key]['neighbor_role'] = 'DR'
                value[key]['state_changes'] = 2 if number == 0 else 5
            if number == 2:
                value.pop(key)
            rounds.append(replace(acquisition, value=c.ParseResult(value, ())))
        if resetting:
            binding = bindings.get('ospf', IOS)
            source = replace(binding.witnesses[0], resets_on_leaving=True,
                             certified=(c.Certified(1, 0, 86400, c.FieldIn('state', {'FULL'}),
                                                    'neighbor_up_duration'),))
            monkeypatch.setitem(bindings.REGISTRY, ('ospf', IOS), replace(binding, witnesses=(source,)))
        return [observed[0], replace(neighbor, rounds=tuple(rounds))]

    result, _, _ = reconcile(monkeypatch, IOS, ['GigabitEthernet5'],
        raw('ios_ospf_interface_loopback_drother.txt'), [raw(name) for name in names],
        captured_names=names, edit_observations=changing)
    assert result.findings[0].evidence_scope != 'interval'
    if hidden == 'membership':
        assert result.status == 'PASS' and result.findings[0].evidence_scope == 'points'
    else:
        assert result.status == 'FAIL'
