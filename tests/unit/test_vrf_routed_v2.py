# SPDX-License-Identifier: GPL-3.0-or-later
"""Address intent selects the routed variant; old plans retain the original rows."""
import json

import pytest
from ansible_collections.converg.verify.plugins.plugin_utils import contract as c
from ansible_collections.converg.verify.plugins.plugin_utils.categories import vrf
from ansible_collections.converg.verify.plugins.plugin_utils.records import Obligation
from test_vrf_categories import NEW, OLD, captures
from test_vrf_routed import (
    EOS_EMPTY,
    EOS_TABLE6,
    IOS_CONFIG,
    IOS_EMPTY,
    IOS_MISSING,
    IOS_MISSING6,
    IOS_ROUTES,
    ROUTED,
    connected,
    details,
    finding,
    gate_raw,
    ios_ipv6,
    ios_unaddressed,
    member_task,
    renamed,
)
from vrf_address_support import ADDRESS, l3_task, run_addresses


def swapped_raw(vendor):
    raw = captures(vendor)
    if vendor == 'ios':
        raw['show vrf detail'] = (OLD / 'LI4__ios__004__LI4-a-02-show-vrf-detail.txt').read_text()
        raw[IOS_CONFIG] = (NEW / 'interfaces-ios-lo102-unaddressed.txt').read_text()
        raw.update(connected('ios', renamed(IOS_MISSING, 'CV_B'), renamed(IOS_MISSING6, 'CV_B'), vrf='CV_B'))
    else:
        raw['show vrf | json'] = (OLD / 'LE6__eos__002__LE6-00-show-vrf-json.txt').read_text()
        raw['show running-config section ^interface'] = (NEW / 'interfaces-eos-lo102.txt').read_text()
        raw['show ip interface | json'] = (OLD / 'LE5__eos__016__LE5-14-show-ip-interface-json.txt').read_text()
        raw.update(connected('eos', renamed(EOS_EMPTY, 'CV_B'), renamed(EOS_TABLE6, 'CV_B'), vrf='CV_B'))
    return raw


@pytest.mark.parametrize('vendor', ['ios', 'eos'])
def test_swapped_order_keeps_the_address_claim_and_names_its_loss(monkeypatch, tmp_path, vendor):
    address = '10.201.2.1/24' if vendor == 'ios' else '10.202.2.1/24'
    records = [l3_task(vendor, name='Loopback102', ipv4=[{'address': address}]), member_task(vendor, 'Loopback102', 'CV_B')]
    outcome = run_addresses(monkeypatch, tmp_path, records, swapped_raw(vendor), required=3)
    expected_codes = ['STATE_MISMATCH'] if vendor == 'ios' else ['EVIDENCE_UNAVAILABLE', 'STATE_MISMATCH']
    assert outcome.result.status == 'FAIL' and outcome.result.codes == expected_codes, outcome.result.summary
    assert 'ipv4 differs from the expressed value; observed ipv4: null' in details(outcome, ADDRESS)
    assert [item.status for item in finding(outcome, 'vrf_interface.member')] == ['met']
    item = next(item for item in outcome.plan.obligations if item.kind == ROUTED)
    assert dict(item.expected) == {'vrf': 'CV_B', 'unaddressed': 'holds'}
    assert item.rows[0].field == 'connected_or_unaddressed'
    if vendor == 'ios':
        assert outcome.rounds == 3
        assert [item.status for item in finding(outcome, ROUTED)] == ['met']
        assert outcome.result.summary.startswith('STATE_MISMATCH: Loopback102 ipv4 differs from the expressed value; observed ipv4: null')
    else:
        assert outcome.rounds == 1
        assert 'converg does not read IPv6 addresses on this platform yet' in details(outcome)
        assert outcome.result.summary.startswith('EVIDENCE_UNAVAILABLE: Loopback102 / connected_or_unaddressed:')
    print('converg FAIL: ' + outcome.result.summary)


@pytest.mark.parametrize('vendor', ['ios', 'eos'])
@pytest.mark.parametrize('deadline,required,status', [(4.0, 1, 'FAIL'), (120.0, 1, 'PASS'), (120.0, 3, 'PASS')])
def test_v2_waits_for_routes_and_required_samples(monkeypatch, tmp_path, vendor, deadline, required, status):
    address = '10.201.1.1/24' if vendor == 'ios' else '10.202.1.1/24'
    outcome = run_addresses(monkeypatch, tmp_path, [member_task(vendor), l3_task(vendor, ipv4=[{'address': address}])],
                            gate_raw(vendor, [IOS_EMPTY, IOS_ROUTES]), deadline=deadline, required=required)
    assert outcome.result.status == status, outcome.result.summary
    assert outcome.rounds == (required + 1 if status == 'PASS' else 1)
    routed = next(item for item in outcome.plan.obligations if item.kind == ROUTED)
    assert dict(routed.expected) == {'vrf': 'CV_A', 'unaddressed': 'holds'}
    if status == 'FAIL':
        assert outcome.result.codes == ['CONVERGENCE_TIMEOUT']
        assert 'observed connected_or_unaddressed: false' in details(outcome)


def test_v2_route_precedes_unreadable_addresses(monkeypatch, tmp_path):
    raw = captures('ios')
    raw['show ip interface'] = ios_unaddressed('Loopback101')
    raw['show ipv6 interface'] = ios_ipv6('Loopback101', 'XYZ')
    outcome = run_addresses(monkeypatch, tmp_path,
                            [l3_task('ios', state='replaced'), member_task('ios')], raw, required=1)
    assert outcome.result.status == 'FAIL'
    assert [item.status for item in finding(outcome, ROUTED)] == ['met']
    assert all(item.obligation_id != next(o.obligation_id for o in outcome.plan.obligations if o.kind == ROUTED)
               for item in outcome.result.findings if item.status == 'failed')


def test_replaced_empty_address_slots_can_pass_as_nothing_to_route(monkeypatch, tmp_path):
    outcome = run_addresses(monkeypatch, tmp_path,
                            [l3_task('ios', name='Loopback102', state='replaced'), member_task('ios', 'Loopback102', 'CV_B')],
                            swapped_raw('ios'), required=3)
    assert outcome.result.status == 'PASS', outcome.result.summary
    assert outcome.rounds == 3
    assert [item.status for item in finding(outcome, ADDRESS)] == ['met']


@pytest.mark.parametrize('mode,field', [(None, 'connected_prefix_present'), ('unknown', 'connected_prefix_present'),
                                      ('holds', 'connected_or_unaddressed')])
def test_v1_and_v2_rows_round_trip(mode, field):
    expected = {'vrf': 'CV_A', **({'unaddressed': mode} if mode is not None else {})}
    item = Obligation('0000000000000001', 'ios-01', ROUTED, 'Loopback101', expected, cell=c.Cell(), category='vrf_interface')
    (row,) = vrf.rows_for(item)
    assert row.field == field
    assert row == c.row_from_dict(json.loads(json.dumps(row.to_dict())))
    assert row.temporal == 'stable' and row.ceiling == 'points'


@pytest.mark.parametrize('value', [None, True, 'sometimes', ''])
def test_routed_variant_refuses_undeclared_values(value):
    item = Obligation('0000000000000001', 'ios-01', ROUTED, 'Loopback101', {'vrf': 'CV_A', 'unaddressed': value},
                      cell=c.Cell(), category='vrf_interface')
    with pytest.raises(ValueError):
        vrf.rows_for(item)
