"""VRF interfaces keep their primary IPv4 address, and VRFs are compared as key sets, at both ends.

Each case is a baseline read and a final read of one device. The baseline goes through the
collector the opening play runs, the plan seals it, and the verdict is reconciled, written as
an artifact and replayed from the written body. The reads are the committed VRF captures
(CAPTURE-NOTES.md, "VRF captures"). The stripped address reads are the SYNTHETIC
`ios_unaddressed` and `eos_unaddressed` forms of LI4-a-16 and LE1-14, as the routed tests use.
"""
import itertools
import json

import pytest
from ansible_collections.converg.verify.plugins.plugin_utils import (
    artifact,
    baseline,
    bindings,
    deciding,
    packs,
    planning,
    preservation,
)
from ansible_collections.converg.verify.plugins.plugin_utils.records import (
    Acquisition,
    Observation,
)
from read_fixtures import timing
from test_seal_logic import HOSTVARS
from test_vrf_categories import OLD, captures, global_args, task
from test_vrf_routed import (
    EOS_EMPTY,
    EOS_TABLE6,
    IOS_EMPTY,
    IOS_MISSING6,
    connected,
    eos_unaddressed,
    ios_unaddressed,
    member_task,
)
from vrf_address_support import ADDRESS, l3_task

IOS, EOS = 'cisco.ios.ios', 'arista.eos.eos'
PLATFORM = {'ios': IOS, 'eos': EOS}
IP_READ = {'ios': 'show ip interface', 'eos': 'show ip interface | json'}
TABLE_READ = {'ios': 'show vrf detail', 'eos': 'show vrf | json'}
# Loopback101 in CV_A holds this address in LI4-a-16 and LE1-14; Loopback0 holds the other.
MEMBER = {'ios': '10.201.1.1/24', 'eos': '10.202.1.1/24'}
LOOPBACK0 = {'ios': '10.100.255.1/32', 'eos': '10.100.255.2/32'}
ROUNDS = 3


def reader(raw):
    def read(command, timeout):
        if command not in raw:
            raise RuntimeError('fixture read unavailable')
        return raw[command]
    return read


def kept_inputs(vendor, before, after, *tasks, with_baseline=True):
    """Seal a plan with a baseline from `before`, and read ROUNDS final rounds from `after`.

    Return the plan, its sealed form, the device fragment and the baseline documents.
    """
    platform = PLATFORM[vendor]
    device = tasks[0]['host']
    ticks = itertools.count()
    document = baseline.collect(device, platform, reader(before), now=lambda: 1 + next(ticks) / 1000)
    records = [{**item, 'sequence': number + 1, 'start_status': 'paired',
                'started_monotonic': 10.0 + number, 'ended_monotonic': 10.5 + number}
               for number, item in enumerate(tasks)]
    documents = [document] if with_baseline else []
    plan = planning.build_plan(records, HOSTVARS, baseline=documents or None, preservation_enabled=True,
                               sampling_policy=planning.SamplingPolicy(initial_delay=0, required_samples=ROUNDS))
    assert not plan.problems, plan.problems
    if with_baseline:
        assert 'rejected' not in plan.baseline[device], plan.baseline
    plan.run_id, plan.observation_started_at = 'vrf-kept', 12
    pack = packs.for_platform(platform)
    observations = []
    for number, planned in enumerate(plan.reads):
        declared = bindings.read_for(planned.platform, planned.read_id, planned.cell)
        rounds = tuple(Acquisition(n, declared.parse(after[planned.command]),
                                   timing(20 + 10 * n + number / 100, 20.001 + 10 * n + number / 100))
                       for n in range(ROUNDS))
        observations.append(Observation(planned.read, device, pack.name, pack.version, rounds))
    sealed = json.loads(json.dumps({**plan.to_dict(), 'digest': plan.digest()}))
    fragment = {'device': device, 'plan_digest': plan.digest(),
                'observations': [item.to_dict() for item in observations]}
    return plan, sealed, fragment, documents


def kept_run(tmp_path, vendor, before, after, *tasks, with_baseline=True):
    """Baseline from `before`, paired changes, ROUNDS final reads from `after`, then replay."""
    plan, sealed, fragment, documents = kept_inputs(vendor, before, after, *tasks, with_baseline=with_baseline)
    result = deciding.reconcile(sealed, [fragment], baseline=documents)
    # The plan is the one seal stores, so its claims must still match its intents.
    assert not [detail for _code, detail in result.problems if 'differ from their intents' in detail], result.problems
    body, _ = deciding.build_body_and_counts(sealed, [fragment, *documents])
    written = artifact.write(tmp_path / 'written', plan.run_id, result, body, {})
    assert written.path.is_file()
    replay = artifact.recomputed_result(result, body)
    assert replay['status'] == result.status and replay['failure_codes'] == result.codes
    assert replay['preservation'] == result.preservation
    return result, plan


def by_peer(result, category):
    findings = [item for item in result.preservation['findings'] if item['category'] == category]
    peers = [item['peer'] for item in findings]
    assert len(peers) == len(set(peers)), peers
    return {item['peer']: item for item in findings}


def statuses(result, plan, kind):
    ids = {item.obligation_id for item in plan.obligations if item.kind == kind}
    return [item.status for item in result.findings if item.obligation_id in ids]


def interface_reads(vendor, *, stripped):
    """The captured reads; with `stripped`, Loopback101 has lost its address and its connected route."""
    raw = captures(vendor)
    if stripped:
        raw[IP_READ[vendor]] = ios_unaddressed('Loopback101') if vendor == 'ios' else eos_unaddressed('Loopback101')
        raw.update(connected('ios', IOS_EMPTY, IOS_MISSING6) if vendor == 'ios' else connected('eos', EOS_EMPTY, EOS_TABLE6))
    return raw


def stripped_finding(finding, vendor):
    assert finding['status'] == 'REFUTED' and finding['claim'] == 'configuration_kept'
    assert finding['in_scope'] is True and finding['exclusion_reason'] is None
    assert finding['evidence_scope'] == 'endpoints'
    assert finding['evidence']['fields'] == {'ipv4': {'baseline': MEMBER[vendor], 'read': None}}
    assert finding['evidence']['baseline']['fields']['ipv4'] == MEMBER[vendor]
    return finding['detail']


@pytest.mark.parametrize('vendor', ['ios', 'eos'])
def test_named_member_that_lost_its_address_is_refuted(tmp_path, vendor):
    # The play moves Loopback101 into CV_A and says nothing about its address.
    result, plan = kept_run(tmp_path, vendor, interface_reads(vendor, stripped=False),
                            interface_reads(vendor, stripped=True), member_task(vendor))
    finding = by_peer(result, 'vrf_interface')['Loopback101']
    detail = stripped_finding(finding, vendor)
    assert detail == (f'ipv4 changed from "{MEMBER[vendor]}" to null. '
                      'The play names Loopback101 and does not set ipv4.')
    assert statuses(result, plan, 'vrf_interface.member') == ['met']
    assert result.status == 'FAIL' and 'PRESERVATION_REFUTED' in result.codes
    # The routed claim fails closed on the empty table, as it does without a baseline.
    assert result.codes == ['EVIDENCE_UNAVAILABLE', 'PRESERVATION_REFUTED']
    counts = result.preservation['counts']
    assert counts['refuted'] == 1 and counts[preservation.NAMED_COUNT] == 1 + int(vendor == 'eos')


@pytest.mark.parametrize('vendor', ['ios', 'eos'])
def test_unnamed_interface_that_lost_its_address_is_refuted(tmp_path, vendor):
    # The play sets Loopback0's own address; Loopback101 is not named.
    play = l3_task(vendor, name='Loopback0', ipv4=[{'address': LOOPBACK0[vendor]}])
    result, plan = kept_run(tmp_path, vendor, interface_reads(vendor, stripped=False),
                            interface_reads(vendor, stripped=True), play)
    findings = by_peer(result, 'vrf_interface')
    detail = stripped_finding(findings['Loopback101'], vendor)
    assert detail == f'ipv4 changed from "{MEMBER[vendor]}" to null.'
    assert 'Loopback0' not in findings
    assert statuses(result, plan, ADDRESS) == ['met']
    assert result.status == 'FAIL' and result.codes == ['PRESERVATION_REFUTED']
    counts = result.preservation['counts']
    assert counts['refuted'] == 1 and counts[preservation.NAMED_COUNT] == 0
    assert counts['kept'] == sum(item['status'] == 'KEPT' for item in findings.values()) > 0


@pytest.mark.parametrize('vendor', ['ios', 'eos'])
@pytest.mark.parametrize('expressed', [True, False])
def test_an_address_claim_decides_the_named_member(tmp_path, vendor, expressed):
    # The address claim landed for interface modules carries `ipv4` in its expected values.
    tasks = [member_task(vendor)]
    if expressed:
        tasks.insert(0, l3_task(vendor, name='Loopback101', ipv4=[{'address': MEMBER[vendor]}]))
    result, plan = kept_run(tmp_path, vendor, interface_reads(vendor, stripped=False),
                            interface_reads(vendor, stripped=True), *tasks)
    findings = by_peer(result, 'vrf_interface')
    if expressed:
        item = next(item for item in plan.obligations if item.kind == ADDRESS)
        assert item.peer == 'Loopback101' and item.expected['ipv4'] == MEMBER[vendor]
        assert 'Loopback101' not in findings
        assert statuses(result, plan, ADDRESS) == ['failed']
        assert 'STATE_MISMATCH' in result.codes and 'PRESERVATION_REFUTED' not in result.codes
        assert result.preservation['counts'][preservation.NAMED_COUNT] == int(vendor == 'eos')
    else:
        assert not any(item.kind == ADDRESS for item in plan.obligations)
        stripped_finding(findings['Loopback101'], vendor)
        assert result.preservation['counts'][preservation.NAMED_COUNT] == 1 + int(vendor == 'eos')


@pytest.mark.parametrize('vendor', ['ios', 'eos'])
@pytest.mark.parametrize('named', [True, False])
def test_unchanged_reads_keep_every_address(tmp_path, vendor, named):
    reads = interface_reads(vendor, stripped=False)
    play = member_task(vendor) if named else l3_task(vendor, name='Loopback0', ipv4=[{'address': LOOPBACK0[vendor]}])
    result, _ = kept_run(tmp_path, vendor, reads, reads, play)
    findings = by_peer(result, 'vrf_interface')
    counts = result.preservation['counts']
    assert result.status == 'PASS', result.summary
    assert counts['refuted'] == 0
    assert all(item['claim'] in preservation.KEPT_CLAIMS for item in findings.values()
               if 'ipv4' in item['evidence']['fields'])
    if named:
        assert findings['Loopback101']['status'] == 'KEPT'
        assert findings['Loopback101']['evidence']['fields']['ipv4'] == {'baseline': MEMBER[vendor], 'read': MEMBER[vendor]}
        assert counts[preservation.NAMED_COUNT] == 1 + int(vendor == 'eos')
        number = 1 + int(vendor == 'eos')
        assert f'{number} named subject' in result.summary
        assert 'compared on configuration the play does not set' in result.summary
    else:
        assert findings['Loopback101']['status'] == 'KEPT' and counts[preservation.NAMED_COUNT] == 0
    assert 'interfaces must keep their primary IPv4 address unless the play sets it' in result.preservation['scope']


# Key sets. The VRF table reads, in capture order (CAPTURE-NOTES.md): IOS before and after the
# first VRFs (ios-pre LI0-02, LI1-02), EOS before and after CV_A (eos-pre LE0-01, LE1-01), and
# IOS before `no vrf definition CV_B` and its last read, with CV_B gone (LI7del).
KEY_SETS = {
    'ios-created': ('ios', 'ios-pre__ios__005__LI0-02-show-vrf-detail.txt', 'LI1__ios__018__LI1-02-show-vrf-detail.txt'),
    'eos-created': ('eos', 'eos-pre__eos__004__LE0-01-show-vrf-json.txt', 'LE1__eos__059__LE1-01-show-vrf-json.txt'),
    'ios-deleted': ('ios', 'LI7del__ios__002__LI7del-before-vrf-detail.txt', 'LI7del__ios__064__LI7del-r030-1-show-vrf-detail.txt'),
}


def vrf_task(vendor, name, state='merged'):
    return task(vendor, 'vrf_global', {**global_args(vendor, name), 'state': state})


def key_set_run(tmp_path, case, *tasks):
    vendor, before, after = KEY_SETS[case]
    before, after = ({TABLE_READ[vendor]: (OLD / name).read_text()} for name in (before, after))
    return kept_run(tmp_path, vendor, before, after, *tasks)


@pytest.mark.parametrize('case,vendor,other', [('ios-created', 'ios', 'CV_C'), ('eos-created', 'eos', 'CV_B')])
def test_a_vrf_created_during_the_window(tmp_path, case, vendor, other):
    result, _ = key_set_run(tmp_path, case, vrf_task(vendor, other))
    finding = by_peer(result, 'vrf')['CV_A']
    assert finding['status'] == 'REESTABLISHED' and finding['claim'] == 'created_during_window'
    assert finding['in_scope'] is True and 'baseline' in finding['evidence']
    assert 'PRESERVATION_REFUTED' not in result.codes
    assert '1 created during the window (absent at baseline)' in result.summary


@pytest.mark.parametrize('case,vendor', [('ios-created', 'ios'), ('eos-created', 'eos')])
def test_a_vrf_the_play_creates_has_no_key_set_finding(tmp_path, case, vendor):
    result, plan = key_set_run(tmp_path, case, vrf_task(vendor, 'CV_A'))
    assert 'CV_A' not in by_peer(result, 'vrf')
    assert statuses(result, plan, 'vrf.present') == ['met']
    assert result.status == 'PASS', result.summary


def test_an_unnamed_vrf_deleted_during_the_window_is_refuted(tmp_path):
    result, _ = key_set_run(tmp_path, 'ios-deleted', vrf_task('ios', 'CV_A'))
    finding = by_peer(result, 'vrf')['CV_B']
    assert finding['status'] == 'REFUTED' and finding['claim'] == 'present_before_implies_present_after'
    assert finding['detail'] == 'CV_B was present at the baseline and is absent at the final read; the transcript did not name it'
    assert result.status == 'FAIL' and result.codes == ['PRESERVATION_REFUTED']


def test_a_vrf_the_play_deletes_has_no_key_set_finding(tmp_path):
    # ios_vrf_global deleted derives no claim yet; the transcript still names CV_B.
    result, _ = key_set_run(tmp_path, 'ios-deleted', vrf_task('ios', 'CV_A'), vrf_task('ios', 'CV_B', 'deleted'))
    assert 'CV_B' not in by_peer(result, 'vrf')
    assert 'CV_B' in result.preservation['context']['excluded']['ios-01']
    assert 'PRESERVATION_REFUTED' not in result.codes
