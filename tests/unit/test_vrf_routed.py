"""vrf_interface.routed: the connected reads as parameterised reads, through observe, publish and enforce."""
import json
from copy import deepcopy
from time import monotonic
from types import SimpleNamespace

import pytest
from ansible.errors import AnsibleError
from ansible_collections.converg.verify.plugins.action import decide as decide_action
from ansible_collections.converg.verify.plugins.action import observe as observe_action
from ansible_collections.converg.verify.plugins.plugin_utils import (
    artifact,
    bindings,
    catalogue,
    deciding,
    observing,
    planning,
    spool,
)
from ansible_collections.converg.verify.plugins.plugin_utils import contract as c
from ansible_collections.converg.verify.plugins.plugin_utils.bindings import eos_vrf, ios_vrf
from ansible_collections.converg.verify.plugins.plugin_utils.bindings import vrf_fields as f
from ansible_collections.converg.verify.plugins.plugin_utils.packs.base import PackError
from support.ledger import anchor_run
from test_deciding import action, enforce_action
from test_parse_ios_ip_interface import SIX
from test_seal_logic import HOSTVARS
from test_vrf_categories import NEW, OLD, captures, task

IOS, EOS = 'cisco.ios.ios', 'arista.eos.eos'
OBSERVE = observing.observe_device
ROUTED = 'vrf_interface.routed'
NO_ROUTE = 'Loopback101 is addressed but no connected route in VRF CV_A names it yet'
NOT_CONFIGURED = 'Loopback101 is not configured on the device, so no connected route can name it'
NO_ADDRESS = 'holds no address converg can see: never set, or removed by the VRF join (IOS-XE and EOS both remove it)'
FIX = 'set the address after the interface joins the VRF'
NO_TABLE = 'has no IPv4 or IPv6 routing table'
UNCHANGEABLE = 'no later read can change this'
IOS4, IOS6 = 'show ip route vrf {} connected', 'show ipv6 route vrf {} connected'
EOS4, EOS6 = 'show ip route vrf {} connected | json', 'show ipv6 route vrf {} connected | json'

# Lab captures (CAPTURE-NOTES.md, "VRF captures"): the member shut (empty table), the
# member up (both routes), the missing tables before the VRF had a family, the IPv6 tables.
IOS_EMPTY = OLD / 'LI3__ios__024__LI3-down-08-show-ip-route-vrf-cv-a-connected.txt'
IOS_ROUTES = OLD / 'LI1__ios__024__LI1-08-show-ip-route-vrf-cv-a-connected.txt'
IOS_MISSING = OLD / 'ios-pre__ios__011__LI0-08-show-ip-route-vrf-cv-a-connected.txt'
IOS_MISSING6 = OLD / 'ios-pre__ios__014__LI0-11-show-ipv6-route-vrf-cv-a-connected.txt'
EOS_EMPTY = OLD / 'LE4__eos__022__LE4-down-06-show-ip-route-vrf-cv-a-connected-json.txt'
EOS_ROUTES = OLD / 'LE1__eos__064__LE1-06-show-ip-route-vrf-cv-a-connected-json.txt'
EOS_TABLE6 = OLD / 'LE1__eos__073__LE1-15-show-ipv6-route-vrf-cv-a-connected-json.txt'
EOS_MISSING = OLD / 'eos-pre__eos__009__LE0-06-show-ip-route-vrf-cv-a-connected-json.txt'
EOS_MISSING6 = OLD / 'eos-pre__eos__018__LE0-15-show-ipv6-route-vrf-cv-a-connected-json.txt'
EOS_ROUTES6 = NEW / 'vr2-b1_0.txt'
IOS_TABLE6 = OLD / 'LI5__ios__004__LI5-b-01-show-ipv6-route-vrf-cv-a-connected.txt'
# The address reads: LI4 holds Loopback101 addressed in CV_A and Loopback102 after the join to
# CV_B removed its address; its IPv6 read lists no loopback. LE1 holds Loopback101 addressed.
IOS_IP = OLD / 'LI4__ios__018__LI4-a-16-show-ip-interface.txt'
IOS_IP6 = OLD / 'LI4__ios__019__LI4-a-17-show-ipv6-interface.txt'
EOS_IP = OLD / 'LE1__eos__072__LE1-14-show-ip-interface-json.txt'
IOS_CONFIG, EOS_CONFIG = 'show running-config | section ^interface', 'show running-config section ^interface'


@pytest.fixture(autouse=True)
def clean_spool():
    spool.close_run()
    spool.clear_capture_failure()
    yield
    spool.close_run()
    spool.clear_capture_failure()


def member_task(vendor, interface='Loopback101', vrf='CV_A'):
    if vendor == 'ios':
        return task('ios', 'vrf_interfaces', {'config': [{'name': interface, 'vrf_name': vrf}], 'state': 'merged'})
    return task('eos', 'vrf', {'name': vrf, 'interfaces': [interface], 'state': 'present'})


def connected(vendor, ipv4, ipv6, vrf='CV_A'):
    """The fixture answers for one VRF's two connected reads; a list is one answer per round."""
    four, six = (IOS4, IOS6) if vendor == 'ios' else (EOS4, EOS6)

    def text(value):
        return [text(item) for item in value] if isinstance(value, list) else (
            value.read_text() if hasattr(value, 'read_text') else value)
    return {four.format(vrf): text(ipv4), six.format(vrf): text(ipv6)}


def observe_run(monkeypatch, tmp_path, record, raw, *, deadline=120.0, required=3, preservation=False):
    """Seal, observe on a stepped clock, decide, publish and enforce one task."""
    policy = planning.SamplingPolicy(initial_delay=0, interval=5, deadline=deadline, required_samples=required)
    plan = planning.build_plan([record], HOSTVARS, sampling_policy=policy, preservation_enabled=preservation)
    assert not plan.problems, plan.problems
    run = spool.open_run(base_dir=tmp_path / 'spool')
    spool.append_task(run, record)
    spool.seal_run(run)
    clock = SimpleNamespace(value=monotonic())
    plan.run_id, plan.observation_started_at = run.token, clock.value
    sealed = {**plan.to_dict(), 'digest': plan.digest()}
    spool.write_document(run, 'plan', sealed)
    anchor_run(run)
    calls = []

    class FixtureConnection:
        def __init__(self, socket_path):
            assert socket_path == 'fixture-socket'

        def get(self, *, command):
            clock.value += 0.01
            calls.append(command)
            answer = raw[command]
            if isinstance(answer, list):
                answer = answer[min(calls.count(command), len(answer)) - 1]
            return answer

    def observe(*args, **kwargs):
        return OBSERVE(*args, **kwargs, now=lambda: clock.value,
                       sleep=lambda seconds: setattr(clock, 'value', clock.value + seconds))

    monkeypatch.setattr(observing, 'observe_device', observe)
    monkeypatch.setattr(observe_action, 'Connection', FixtureConnection)
    observer = action(observe_action, monkeypatch)
    observer._task.delegate_to = record['host']
    observer._connection = SimpleNamespace(socket_path='fixture-socket')
    observer.run()
    anchor_run(run)
    fragment = spool.read_anchored(run, observing.observation_document_name(record['host']))
    result = deciding.reconcile(sealed, [fragment])
    body, _ = deciding.build_body_and_counts(sealed, [fragment])
    written = artifact.write(tmp_path / 'written', sealed['run_id'], result, body, {})
    assert written.path.is_file()
    assert artifact.recomputed_result(result, body)['status'] == result.status
    action(decide_action, monkeypatch).run()
    anchor_run(run)
    if result.status == 'PASS':
        assert action(enforce_action, monkeypatch).run()['converg_status'] == 'PASS'
    else:
        with pytest.raises(AnsibleError):
            action(enforce_action, monkeypatch).run()
    rounds = max(len(item['rounds']) for item in fragment['observations'])
    return SimpleNamespace(plan=plan, fragment=fragment, result=result, rounds=rounds, calls=calls)


def finding(outcome, kind):
    ids = {item.obligation_id for item in outcome.plan.obligations if item.kind == kind}
    return [item for item in outcome.result.findings if item.obligation_id in ids]


def details(outcome, kind=ROUTED):
    return ' | '.join(item.detail for item in finding(outcome, kind))


def renamed(path, vrf):
    # SYNTHETIC: a CV_A table capture renamed to another VRF, until that VRF's own capture exists.
    return path.read_text().replace('CV_A', vrf)


def ios_unaddressed(name):
    # SYNTHETIC: LI4's show ip interface with NAME's block replaced by the block LI4 printed for
    # Loopback102 after the VRF join removed its address.
    out, skip = [], False
    for line in IOS_IP.read_text().splitlines(keepends=True):
        if line.strip() and not line.startswith(' '):
            skip = line.startswith(f'{name} is ')
            if skip:
                out += [f'{name} is up, line protocol is up\n', '  Internet protocol processing disabled\n']
        if not skip:
            out.append(line)
    assert out != IOS_IP.read_text().splitlines(keepends=True)
    return ''.join(out)


def eos_unaddressed(name):
    # SYNTHETIC: LE1-14 with NAME's primary address 0.0.0.0/0, how EOS prints an interface without one.
    payload = json.loads(EOS_IP.read_text())
    record = payload['interfaces'][name]
    record['interfaceAddressBrief']['ipAddr'] = {'address': '0.0.0.0', 'maskLen': 0}
    record['interfaceAddress']['primaryIp'] = {'address': '0.0.0.0', 'maskLen': 0}
    return json.dumps(payload, indent=4)


def ios_ipv6(name, flags=None):
    # SYNTHETIC: the lab-shaped show ipv6 interface block of test_parse_ios_ip_interface for NAME.
    body = [line.replace('Loopback102', name) for line in SIX]
    if flags:
        body[4] = body[4].rstrip() + f' [{flags}]'
    return '\n'.join(body) + '\n'


def gate_raw(vendor, rounds):
    raw = captures(vendor)
    if vendor == 'ios':
        raw.update(connected('ios', rounds, IOS_MISSING6))
    else:
        raw.update(connected('eos', [EOS_EMPTY if item is IOS_EMPTY else EOS_ROUTES for item in rounds], EOS_TABLE6))
    return raw


# Gate (design 8.1): the member shut, then up.


@pytest.mark.parametrize('vendor', ['ios', 'eos'])
def test_routed_times_out_when_the_deadline_ends_on_an_empty_table(monkeypatch, tmp_path, vendor):
    outcome = observe_run(monkeypatch, tmp_path, member_task(vendor), gate_raw(vendor, [IOS_EMPTY, IOS_ROUTES]),
                          deadline=4.0, required=1)
    assert outcome.rounds == 1
    assert outcome.result.status == 'FAIL' and outcome.result.codes == ['CONVERGENCE_TIMEOUT'], outcome.result.summary
    assert details(outcome) == (f'{ROUTED} did not settle before the observation ended ({NO_ROUTE}; '
                                'observed connected_prefix_present: false): observation deadline expired')
    assert [item.status for item in finding(outcome, 'vrf_interface.member')] == ['met']


@pytest.mark.parametrize('vendor', ['ios', 'eos'])
@pytest.mark.parametrize('required', [1, 3])
def test_routed_passes_once_the_required_samples_hold(monkeypatch, tmp_path, vendor, required):
    outcome = observe_run(monkeypatch, tmp_path, member_task(vendor), gate_raw(vendor, [IOS_EMPTY, IOS_ROUTES]),
                          required=required)
    assert outcome.result.status == 'PASS', outcome.result.summary
    # One empty round, then exactly the required healthy rounds: never fewer, never more.
    assert outcome.rounds == required + 1
    assert [item.status for item in finding(outcome, ROUTED)] == ['met']
    routed = next(item for item in outcome.plan.obligations if item.kind == ROUTED)
    assert dict(routed.expected) == {'vrf': 'CV_A'} and routed.required_samples == required
    commands = sorted(outcome.plan.reads[number].command for number in range(len(outcome.plan.reads))
                      if outcome.plan.reads[number].read_id.startswith('vrf.connected'))
    four, six = (IOS4, IOS6) if vendor == 'ios' else (EOS4, EOS6)
    assert commands == sorted([four.format('CV_A'), six.format('CV_A')])


@pytest.mark.parametrize('vendor', ['ios', 'eos'])
def test_two_members_in_two_vrfs_seal_two_instances_per_family(vendor):
    if vendor == 'ios':
        record = task('ios', 'vrf_interfaces', {'config': [{'name': 'Loopback101', 'vrf_name': 'CV_A'},
                                                           {'name': 'Loopback102', 'vrf_name': 'CV_B'}], 'state': 'merged'})
    else:
        record = task('eos', 'vrf', {'aggregate': [{'name': 'CV_A', 'interfaces': ['Loopback101']},
                                                   {'name': 'CV_B', 'interfaces': ['Loopback102']}], 'state': 'present'})
    plan = planning.build_plan([record], HOSTVARS, preservation_enabled=False)
    assert not plan.problems, plan.problems
    reads = {item.read: item for item in plan.reads if item.read_id.startswith('vrf.connected')}
    four, six = (IOS4, IOS6) if vendor == 'ios' else (EOS4, EOS6)
    assert sorted(item.command for item in reads.values()) == sorted(
        [four.format('CV_A'), four.format('CV_B'), six.format('CV_A'), six.format('CV_B')])
    assert len(reads) == 4 and len({item.read for item in reads.values()}) == 4
    for interface, vrf, other in (('Loopback101', 'CV_A', 'CV_B'), ('Loopback102', 'CV_B', 'CV_A')):
        routed = next(item for item in plan.obligations if item.kind == ROUTED and item.peer == interface)
        mine = [reads[ref] for ref in routed.reads if ref in reads]
        assert sorted(item.read_id for item in mine) == ['vrf.connected', 'vrf.connected6']
        assert all(dict(item.parameters) == {'vrf': vrf} for item in mine)
        assert not any(other in item.command or interface in item.command for item in mine)


# When the claim is judged (four rules, categories.vrf.routed_rows).


def unaddressed_raw(vendor, ipv4, ipv6):
    """A member with no address converg can see. IOS: Loopback102 in CV_B, as LI4 left it.
    EOS: Loopback101 in CV_A with no primary address."""
    raw = captures(vendor)
    if vendor == 'ios':
        raw['show vrf detail'] = (OLD / 'LI4__ios__004__LI4-a-02-show-vrf-detail.txt').read_text()
        raw.update(connected('ios', renamed(ipv4, 'CV_B'), renamed(ipv6, 'CV_B'), vrf='CV_B'))
        return raw, member_task('ios', 'Loopback102', 'CV_B'), 'Loopback102'
    raw['show ip interface | json'] = eos_unaddressed('Loopback101')
    raw.update(connected('eos', ipv4, ipv6))
    return raw, member_task('eos'), 'Loopback101'


@pytest.mark.parametrize('vendor', ['ios', 'eos'])
def test_a_member_with_no_address_ends_at_once_and_names_the_fix(monkeypatch, tmp_path, vendor):
    # IOS: an IPv4 table and no IPv6 family, as LI1 left CV_A. EOS: both tables, empty.
    raw, record, name = unaddressed_raw(vendor, *((IOS_EMPTY, IOS_MISSING6) if vendor == 'ios' else (EOS_EMPTY, EOS_TABLE6)))
    outcome = observe_run(monkeypatch, tmp_path, record, raw)
    assert outcome.result.status == 'FAIL' and outcome.result.codes == ['EVIDENCE_UNAVAILABLE'], outcome.result.summary
    assert outcome.rounds == 1
    text = details(outcome)
    assert f'{name} / connected_prefix_present: unreadable (field_unreadable); ' in text, text
    assert f'{name} {NO_ADDRESS}' in text and FIX in text and text.endswith(UNCHANGEABLE) and NO_TABLE not in text
    assert text.count(NO_ADDRESS) == 1
    assert [item.status for item in finding(outcome, 'vrf_interface.member')] == ['met']


@pytest.mark.parametrize('vendor', ['ios', 'eos'])
def test_a_member_with_no_address_in_a_vrf_without_tables_names_both(monkeypatch, tmp_path, vendor):
    raw, record, _name = unaddressed_raw(vendor, *((IOS_MISSING, IOS_MISSING6) if vendor == 'ios' else (EOS_MISSING, EOS_MISSING6)))
    outcome = observe_run(monkeypatch, tmp_path, record, raw)
    assert outcome.result.status == 'FAIL' and outcome.result.codes == ['EVIDENCE_UNAVAILABLE'], outcome.result.summary
    assert outcome.rounds == 1
    vrf = 'CV_B' if vendor == 'ios' else 'CV_A'
    text = details(outcome)
    # The whole sentence and the terminal note fit within the bounded finding detail.
    assert NO_ADDRESS in text and FIX in text and text.endswith(UNCHANGEABLE), text
    assert f'{FIX}; VRF {vrf} {NO_TABLE}, so no member can hold an address or route; {UNCHANGEABLE}' in text


@pytest.mark.parametrize('vendor', ['ios', 'eos'])
def test_an_addressed_member_with_no_tables_times_out(monkeypatch, tmp_path, vendor):
    raw = captures(vendor)
    raw.update(connected('ios', IOS_MISSING, IOS_MISSING6) if vendor == 'ios' else
               connected('eos', EOS_MISSING, EOS_MISSING6))
    outcome = observe_run(monkeypatch, tmp_path, member_task(vendor), raw, deadline=4.0, required=1)
    assert outcome.result.status == 'FAIL' and outcome.result.codes == ['CONVERGENCE_TIMEOUT'], outcome.result.summary
    assert NO_ROUTE in details(outcome) and NO_ADDRESS not in details(outcome)


def test_a_route_proves_the_member_when_no_address_is_visible(monkeypatch, tmp_path):
    raw = captures('eos')
    raw['show ip interface | json'] = eos_unaddressed('Loopback101')
    outcome = observe_run(monkeypatch, tmp_path, member_task('eos'), raw, required=1)
    assert outcome.result.status == 'PASS', outcome.result.summary


def test_a_route_proves_the_member_when_its_address_is_unreadable(monkeypatch, tmp_path):
    raw = captures('ios')
    raw['show ip interface'] = ios_unaddressed('Loopback101')
    raw['show ipv6 interface'] = ios_ipv6('Loopback101', 'XYZ')
    outcome = observe_run(monkeypatch, tmp_path, member_task('ios'), raw, required=1)
    assert outcome.result.status == 'PASS', outcome.result.summary


def test_an_unreadable_address_without_a_route_takes_the_part_reason(monkeypatch, tmp_path):
    raw = captures('ios')
    raw['show ip interface'] = ios_unaddressed('Loopback101')
    raw['show ipv6 interface'] = ios_ipv6('Loopback101', 'XYZ')
    raw.update(connected('ios', IOS_EMPTY, IOS_TABLE6))
    outcome = observe_run(monkeypatch, tmp_path, member_task('ios'), raw)
    assert outcome.result.status == 'FAIL' and outcome.result.codes == ['EVIDENCE_UNAVAILABLE'], outcome.result.summary
    assert outcome.rounds == 1
    text = details(outcome)
    assert 'Loopback101 / connected_prefix_present: unreadable (unknown_word)' in text and NO_ADDRESS not in text, text
    assert text.endswith(UNCHANGEABLE)


@pytest.mark.parametrize('ipv6,status', [(True, 'CONVERGENCE_TIMEOUT'), (False, 'EVIDENCE_UNAVAILABLE')])
def test_an_ios_ipv6_address_is_an_address(monkeypatch, tmp_path, ipv6, status):
    # Loopback101 with no IPv4 address and empty CV_A tables: an IPv6 address means a route
    # can still come; without one converg cannot judge. No capture holds an IOS IPv6 route
    # in a VRF, so the PASS half waits for the lab window.
    raw = captures('ios')
    raw['show ip interface'] = ios_unaddressed('Loopback101')
    if ipv6:
        raw['show ipv6 interface'] = ios_ipv6('Loopback101')
    raw.update(connected('ios', IOS_EMPTY, IOS_TABLE6))
    outcome = observe_run(monkeypatch, tmp_path, member_task('ios'), raw, deadline=4.0, required=1)
    assert outcome.result.codes == [status], outcome.result.summary
    assert (NO_ROUTE in details(outcome)) is ipv6


def test_two_members_of_one_vrf_are_judged_apart(monkeypatch, tmp_path):
    raw = captures('ios')
    # SYNTHETIC: the extracted interface blocks with Loopback102 moved from CV_B into CV_A.
    raw[IOS_CONFIG] = raw[IOS_CONFIG].replace(' vrf forwarding CV_B', ' vrf forwarding CV_A')
    record = task('ios', 'vrf_interfaces', {'config': [{'name': 'Loopback101', 'vrf_name': 'CV_A'},
                                                       {'name': 'Loopback102', 'vrf_name': 'CV_A'}], 'state': 'merged'})
    outcome = observe_run(monkeypatch, tmp_path, record, raw, required=3)
    assert outcome.result.status == 'FAIL' and outcome.result.codes == ['EVIDENCE_UNAVAILABLE'], outcome.result.summary
    by_peer = {item.peer: item for item in outcome.plan.obligations if item.kind == ROUTED}
    status = {next(o.peer for o in by_peer.values() if o.obligation_id == item.obligation_id): item.status
              for item in finding(outcome, ROUTED)}
    assert status == {'Loopback101': 'met', 'Loopback102': 'failed'}, status
    # The terminal member does not cut the routed member short of its three samples.
    assert outcome.rounds == 3
    assert 'Loopback102 holds no address' in details(outcome)


def test_preservation_reads_line_protocol_from_the_shared_family(monkeypatch, tmp_path):
    outcome = observe_run(monkeypatch, tmp_path, member_task('eos'), captures('eos'), required=1, preservation=True)
    assert outcome.result.status == 'PASS', outcome.result.summary
    interfaces = [item for item in outcome.result.preservation['findings'] if item['category'] == 'vrf_interface']
    assert interfaces and all(item['status'] == 'HEALTHY_AT_READ' for item in interfaces), interfaces
    assert {item['evidence']['state'] for item in interfaces} == {'up'}


# A claimed interface outside the VRF ends at once (core: terminal condition_unmet).


@pytest.mark.parametrize('vendor', ['ios', 'eos'])
def test_a_wrong_member_ends_after_one_round(monkeypatch, tmp_path, vendor):
    raw = captures(vendor)
    if vendor == 'ios':
        record, name, held = member_task('ios', 'Loopback102'), 'Loopback102', 'CV_B'
    else:
        raw[EOS_CONFIG] = (NEW / 'default-interfaces-eos.txt').read_text()
        record, name, held = member_task('eos', 'Ethernet1'), 'Ethernet1', 'default'
    outcome = observe_run(monkeypatch, tmp_path, record, raw)
    assert outcome.result.status == 'FAIL', outcome.result.summary
    assert sorted(outcome.result.codes) == ['EVIDENCE_UNAVAILABLE', 'STATE_MISMATCH'], outcome.result.summary
    assert outcome.rounds == 1
    text = details(outcome)
    assert f'{name} / connected_prefix_present: condition_unmet (vrf: {held})' in text and text.endswith(UNCHANGEABLE), text


def test_the_sealed_condition_round_trips(monkeypatch, tmp_path):
    from ansible_collections.converg.verify.plugins.plugin_utils.records import Obligation
    plan = planning.build_plan([member_task('ios')], HOSTVARS, preservation_enabled=False)
    routed = next(item for item in plan.obligations if item.kind == ROUTED)
    (row,) = routed.rows
    assert row.expected == c.Conditional(((c.FieldIn('vrf', frozenset({'CV_A'})), c.Equals(True)),))
    data = json.loads(json.dumps(routed.to_dict()))
    assert Obligation(**data).to_dict() == data
    assert c.row_from_dict(json.loads(json.dumps(row.to_dict()))) == row
    # observe_run decides from the serialised plan and recomputes the written result.
    outcome = observe_run(monkeypatch, tmp_path, member_task('ios'), captures('ios'), required=1)
    assert outcome.result.status == 'PASS', outcome.result.summary


def test_an_unreadable_vrf_line_is_the_part_reason_not_a_condition(monkeypatch, tmp_path):
    raw = captures('ios')
    raw[IOS_CONFIG] = 'interface Loopback101\n vrf forwarding CV_A extra\n'
    outcome = observe_run(monkeypatch, tmp_path, member_task('ios'), raw, deadline=4.0, required=1)
    assert outcome.result.codes == ['EVIDENCE_UNAVAILABLE'], outcome.result.summary
    text = details(outcome)
    assert 'Loopback101 / connected_prefix_present: unreadable (' in text and 'condition_unmet' not in text, text


@pytest.mark.parametrize('vendor', ['ios', 'eos'])
def test_one_family_missing_and_the_other_populated_passes(monkeypatch, tmp_path, vendor):
    raw = captures(vendor)
    # IOS: IPv4 routes, no IPv6 family. EOS: no IPv4 table, an IPv6 route.
    raw.update(connected('ios', IOS_ROUTES, IOS_MISSING6) if vendor == 'ios' else
               connected('eos', EOS_MISSING, EOS_ROUTES6))
    outcome = observe_run(monkeypatch, tmp_path, member_task(vendor), raw, required=1)
    assert outcome.result.status == 'PASS', outcome.result.summary


def synthetic_unknown_interface(text):
    # SYNTHETIC: the LI1-08 capture with both routes moved to an interface of an undeclared type.
    return text.replace('directly connected, Loopback101', 'directly connected, Nve101')


def test_a_route_on_an_unreadable_interface_credits_nobody(monkeypatch, tmp_path):
    raw = captures('ios')
    raw.update(connected('ios', synthetic_unknown_interface(IOS_ROUTES.read_text()), IOS_MISSING6))
    outcome = observe_run(monkeypatch, tmp_path, member_task('ios'), raw, deadline=4.0, required=1)
    assert outcome.result.status == 'FAIL' and outcome.result.codes == ['EVIDENCE_UNAVAILABLE'], outcome.result.summary
    assert 'Loopback101 / connected_prefix_present: unreadable (uncertified_name)' in details(outcome)
    parts = [part for item in outcome.fragment['observations'] for r in item['rounds'] for part in r.get('parts', ())]
    assert parts and all(part['fields'] == ['connected_prefix_present'] for part in parts)


def test_a_part_on_another_route_leaves_a_credited_member_proven(monkeypatch, tmp_path):
    raw = captures('ios')
    # SYNTHETIC: only the local route moved to an interface of an undeclared type.
    text = IOS_ROUTES.read_text().replace('10.201.1.1/32 is directly connected, Loopback101',
                                          '10.201.1.1/32 is directly connected, Nve101')
    raw.update(connected('ios', text, IOS_MISSING6))
    outcome = observe_run(monkeypatch, tmp_path, member_task('ios'), raw, required=1)
    assert outcome.result.status == 'PASS', outcome.result.summary


@pytest.mark.parametrize('vendor', ['ios', 'eos'])
def test_a_table_printed_for_another_vrf_is_an_integrity_failure(monkeypatch, tmp_path, vendor):
    raw = captures(vendor)
    # The device answers the CV_B reads with the CV_A tables it printed.
    raw.update(connected('ios', IOS_ROUTES, IOS_MISSING6, vrf='CV_B') if vendor == 'ios' else
               connected('eos', EOS_ROUTES, EOS_TABLE6, vrf='CV_B'))
    outcome = observe_run(monkeypatch, tmp_path, member_task(vendor, vrf='CV_B'), raw)
    assert 'INTEGRITY_FAILED' in outcome.result.codes, outcome.result.summary
    assert 'printed VRF CV_A for the sealed parameter CV_B' in details(outcome)


REFUSED = ['all', '', 'CV A', 'CV"A', "CV'A", 'x' * 65, '..', 'CV;reload', 'CV|A', 'CV{vrf}']


@pytest.mark.parametrize('platform', [IOS, EOS])
def test_parameter_floor_and_the_formatted_command(platform):
    for value in REFUSED:
        assert not f.vrf_parameter(value), value
    assert f.vrf_parameter('CV_A') and f.vrf_parameter('x' * 64)
    subject = c.SubjectKey('router-01', c.Cell(), 'Loopback101')
    intent = c.AssertionSet('vrf_interface', subject, platform, (c.Assertion('vrf', 'CV_A'),))
    suffix = '' if platform == IOS else ' | json'
    for read_id, family in (('vrf.connected', 'ip'), ('vrf.connected6', 'ipv6')):
        read = bindings.declared_read(platform, read_id)
        assert read.parameters == ('vrf',) and dict(read.sources) == {'vrf': 'attribute:vrf'}
        assert read.domains['vrf'] is f.vrf_parameter and read.key_domain is f.prefix_key
        assert read.cell == c.Cell() and read.enumerates is False and read.certified
        assert any(item is read for item in bindings.get('vrf', platform).reads)
        assert any(item is read for item in bindings.get('vrf_interface', platform).reads)
        parameters = read.arguments(subject, intent)
        assert parameters == {'vrf': 'CV_A'}
        assert read.command_for(parameters, c.Cell()) == f'show {family} route vrf CV_A connected{suffix}'
        for value in REFUSED:
            with pytest.raises(ValueError):
                read.command_for({'vrf': value}, c.Cell())
    # The interface binding keeps a literal read in the empty cell beside the templates.
    assert any(not item.parameters and item.cell == c.Cell() for item in bindings.get('vrf_interface', platform).reads)


@pytest.mark.parametrize('vendor', ['ios', 'eos'])
def test_in_default_derives_no_routed_obligation(vendor):
    if vendor == 'ios':
        record = task('ios', 'vrf_interfaces', {'config': [{'name': 'GigabitEthernet2'}], 'state': 'replaced'})
    else:
        record = task('eos', 'vrf', {'name': 'default', 'interfaces': ['Ethernet1'], 'state': 'present'})
    plan = planning.build_plan([record], HOSTVARS, preservation_enabled=False)
    assert not plan.problems, plan.problems
    kinds = [item.kind for item in plan.obligations if item.category == 'vrf_interface']
    assert kinds == ['vrf_interface.in_default']
    assert not any(item.read_id.startswith('vrf.connected') for item in plan.reads)


@pytest.mark.parametrize('value', ['CV;reload', 'CV|A', "CV'A", 'x' * 65, '..', 'all', 'CV{vrf}'])
def test_a_planted_vrf_name_never_reaches_a_command_or_identity(monkeypatch, value):
    built = []
    original = c.Read.command_for

    def command_for(self, parameters, cell):
        built.append(dict(parameters))
        return original(self, parameters, cell)

    monkeypatch.setattr(c.Read, 'command_for', command_for)
    plan = planning.build_plan([member_task('ios', vrf=value)], HOSTVARS, preservation_enabled=False)
    assert not any(value in parameters.values() for parameters in built), built
    assert not any(value in item.command or value in json.dumps(item.to_dict()) for item in plan.reads)
    assert ('INTEGRITY_FAILED', 'read parameter is outside its declared domain') in plan.problems


def test_catalogue_names_the_reads_and_when_the_claim_is_judged():
    text = catalogue.render('vrf_interface')
    assert (f'vrf_interface | {IOS} | {ROUTED} | platform.interfaces, vrf.connected, vrf.connected6, '
            'vrf.ip_interface, vrf.ip_interface6, vrf.ipv6_config, vrf.table | points') in text
    assert (f'vrf_interface | {EOS} | {ROUTED} | platform.interfaces, vrf.connected, vrf.connected6, '
            'vrf.interfaces, vrf.table | points') in text
    for phrase in (('converg judges it for a member it can see an address for, or that a connected route in the VRF '
                    'already names'), 'an addressed member without a route is CONVERGENCE_TIMEOUT',
                   'a member with no address converg can see is a terminal EVIDENCE_UNAVAILABLE',
                   'IOS-XE and EOS both remove an interface\'s addresses when it joins a VRF',
                   'IPv6 addresses are read on IOS-XE only'):
        assert phrase in text, phrase


# Typed evidence of the four connected reads.

CONNECTED_CASES = [
    (IOS, 'vrf.connected', IOS_ROUTES, {'vrf': 'CV_A', 'table_exists': True, 'routes': {
        '10.201.1.0/24': {'type': 'connected', 'interface': 'Loopback101'},
        '10.201.1.1/32': {'type': 'local', 'interface': 'Loopback101'}}}),
    (IOS, 'vrf.connected', IOS_EMPTY, {'vrf': 'CV_A', 'table_exists': True, 'routes': {}}),
    (IOS, 'vrf.connected', IOS_MISSING, {'vrf': 'CV_A', 'table_exists': False, 'routes': {}}),
    (IOS, 'vrf.connected6', IOS_MISSING6, {'vrf': 'CV_A', 'table_exists': False, 'routes': {}}),
    (IOS, 'vrf.connected6', OLD / 'LI5__ios__004__LI5-b-01-show-ipv6-route-vrf-cv-a-connected.txt',
     {'vrf': 'CV_A', 'table_exists': True, 'routes': {}}),
    (EOS, 'vrf.connected', EOS_ROUTES, {'vrf': 'CV_A', 'table_exists': True, 'routes': {
        '10.202.1.0/24': {'type': 'connected', 'interface': 'Loopback101'}}}),
    (EOS, 'vrf.connected', EOS_EMPTY, {'vrf': 'CV_A', 'table_exists': True, 'routes': {}}),
    (EOS, 'vrf.connected', EOS_MISSING, {'vrf': 'CV_A', 'table_exists': False, 'routes': {}}),
    (EOS, 'vrf.connected6', EOS_MISSING6, {'vrf': 'CV_A', 'table_exists': False, 'routes': {}}),
    (EOS, 'vrf.connected6', EOS_TABLE6, {'vrf': 'CV_A', 'table_exists': True, 'routes': {}}),
    # IPv6 routing off, then on; the connected route is listed in both.
    *((EOS, 'vrf.connected6', NEW / name, {'vrf': 'CV_A', 'table_exists': True, 'routes': {
        '2001:db8:202:1::/64': {'type': 'connected', 'interface': 'Loopback101'}}})
      for name in ('vr2-a_0.txt', 'vr2-b1_0.txt', 'vr2-b40_0.txt')),
]


@pytest.mark.parametrize('platform,read_id,path,expected', CONNECTED_CASES,
                         ids=[f'{p.split(".")[0]}-{r}-{path.name[:24]}' for p, r, path, _ in CONNECTED_CASES])
def test_registered_connected_reads_project_typed_evidence(platform, read_id, path, expected):
    read = bindings.declared_read(platform, read_id)
    value = read.parse(path.read_text()).value
    assert value == expected
    read.schema(json.loads(json.dumps(value)))


@pytest.mark.parametrize('platform', [IOS, EOS])
@pytest.mark.parametrize('damage', ['extra', 'missing', 'vrf', 'exists', 'routes', 'missing_with_routes', 'prefix',
                                    'family', 'type', 'interface', 'route_field'])
def test_connected_schema_refuses_damaged_values(platform, damage):
    read = bindings.declared_read(platform, 'vrf.connected')
    value = deepcopy(read.parse((IOS_ROUTES if platform == IOS else EOS_ROUTES).read_text()).value)
    prefix = next(iter(value['routes']))
    if damage == 'extra':
        value['secret'] = 'unclaimed'
    elif damage == 'missing':
        del value['table_exists']
    elif damage == 'vrf':
        value['vrf'] = 'CV A'
    elif damage == 'exists':
        value['table_exists'] = 'yes'
    elif damage == 'routes':
        value['routes'] = []
    elif damage == 'missing_with_routes':
        value['table_exists'] = False
    elif damage == 'prefix':
        value['routes']['10.0.0.1/8'] = value['routes'].pop(prefix)
    elif damage == 'family':
        value['routes']['2001:db8::/64'] = value['routes'].pop(prefix)
    elif damage == 'type':
        value['routes'][prefix]['type'] = 'bgp'
    elif damage == 'interface':
        value['routes'][prefix]['interface'] = 'Loopback 101'
    else:
        value['routes'][prefix]['secret'] = 'unclaimed'
    with pytest.raises(ValueError):
        read.schema(value)


def test_an_eos_connected_value_names_exactly_one_vrf():
    payload = json.loads(EOS_ROUTES.read_text())
    payload['vrfs']['CV_B'] = deepcopy(payload['vrfs']['CV_A'])
    with pytest.raises(PackError, match='the read names one VRF'):
        bindings.declared_read(EOS, 'vrf.connected').parse(json.dumps(payload))


def test_the_ios_ipv6_address_read_projects_typed_evidence():
    read = bindings.declared_read(IOS, 'vrf.ip_interface6')
    assert (read.command, read.enumerates, read.cell, read.parameters) == ('show ipv6 interface', True, c.Cell(), ())
    value = read.parse(IOS_IP6.read_text()).value
    assert value == {'GigabitEthernet1': {'key': 'GigabitEthernet1', 'present': True, 'has_ipv6': True,
                                        'ipv6_addresses': ('2001:db8::2/64',), 'ipv6_link_local': 'fe80::e00:b8ff:fef6:8f00',
                                        'ipv6_eui_prefixes': ()}}
    read.schema(json.loads(json.dumps(value)))
    flagged = read.parse(ios_ipv6('Loopback101', 'XYZ'))
    assert [(part.key, part.fields, part.reason) for part in flagged.unreadable] == [
        ('Loopback101', frozenset({'has_ipv6', 'ipv6_addresses', 'ipv6_link_local', 'ipv6_eui_prefixes'}), 'unknown_word')]
    assert read.parse(ios_ipv6('Loopback101')).value['Loopback101']['has_ipv6'] is True
    with pytest.raises(ValueError):
        read.schema({'Loopback101': {'key': 'Loopback101', 'present': True, 'has_ipv6': 'yes'}})


def test_the_parsers_keep_their_public_shape():
    assert set(ios_vrf.parse_connected(IOS_ROUTES.read_text())) == {'vrf', 'table_exists', 'missing_form', 'gateway', 'routes'}
    assert set(eos_vrf.parse_connected(EOS_ROUTES.read_text())) == {'CV_A'}


@pytest.mark.parametrize('expected', [{'vrf': 'default'}, {'vrf': 'CV A'}, {}, {'vrf': 'CV_A', 'present': True}])
def test_routed_rows_refuse_an_expectation_that_names_no_vrf(expected):
    from ansible_collections.converg.verify.plugins.plugin_utils.categories import vrf
    from ansible_collections.converg.verify.plugins.plugin_utils.records import Obligation
    item = Obligation('0000000000000001', 'ios-01', ROUTED, 'Loopback101', expected,
                      cell=c.Cell(), category='vrf_interface')
    with pytest.raises(ValueError, match='disagrees with its claim kind'):
        vrf.rows_for(item)
    named = Obligation('0000000000000001', 'ios-01', ROUTED, 'Loopback101', {'vrf': 'CV_A'},
                       cell=c.Cell(), category='vrf_interface')
    (row,) = vrf.rows_for(named)
    expected = c.Conditional(((c.FieldIn('vrf', frozenset({'CV_A'})), c.Equals(True)),))
    assert (row.field, row.expected, row.temporal, row.ceiling, row.failure_code, row.missing_code) == (
        'connected_prefix_present', expected, 'stable', 'points', 'CONVERGENCE_TIMEOUT', 'CONVERGENCE_TIMEOUT')
    assert (row.detail, row.missing_detail) == (NO_ROUTE, NOT_CONFIGURED)
