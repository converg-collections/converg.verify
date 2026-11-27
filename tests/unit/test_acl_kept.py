"""Unnamed access lists and interface slots keep their configuration from the baseline to the read.

Every case is a pair of real reads of one device, in capture order: the earlier read is the
pre-change baseline and the later one the final read. The baseline goes through the same
collector the opening play runs, is sealed into the plan, and the verdict is recomputed from
the written artifact body.
"""
import itertools
import json

import pytest
from ansible_collections.converg.verify.plugins.plugin_utils import (
    artifact,
    baseline,
    bindings,
    catalogue,
    deciding,
    packs,
    planning,
)
from ansible_collections.converg.verify.plugins.plugin_utils import contract as c
from ansible_collections.converg.verify.plugins.plugin_utils.bindings import acl_fields as f
from ansible_collections.converg.verify.plugins.plugin_utils.categories import acl
from ansible_collections.converg.verify.plugins.plugin_utils.categories import (
    acl_attachment_records as attachment,
)
from ansible_collections.converg.verify.plugins.plugin_utils.packs import interface_blocks as ib
from ansible_collections.converg.verify.plugins.plugin_utils.records import (
    Acquisition,
    Observation,
)
from read_fixtures import timing
from test_acl_attachment import interface
from test_acl_attachment import task as attachment_task
from test_acl_capture_verdicts import ports
from test_acl_category import EOS, FIXTURES, IOS, deny, permit, task
from test_seal_logic import HOSTVARS

V4 = acl.CELLS[0]
NO_CELL = c.Cell()
EOS_SYSTEM = 'default-control-plane-acl'
IOS_IMPLICIT = 'meraki-fqdn-dns'


def eos_reads(name):
    return {(f.LIST, V4): (FIXTURES / f'eos_acl_ipv4_veos_{name}.json').read_text()}


def ios_reads(name):
    config = (FIXTURES / f'ios_acl_config_{name}.txt').read_text()
    return {(f.LIST, V4): (FIXTURES / f'ios_acl_ipv4_{name}.txt').read_text(),
            (f.CONFIG, V4): config, (f.CONFIG, acl.CELLS[1]): config}


def slot_reads(name):
    # The include read carries every interface header and slot line, as the attachment tests use it.
    raw = (FIXTURES / f'ios_acl_attachment_a3_{name}.txt').read_text()
    return {(attachment.SLOTS_READ, NO_CELL): raw, (ib.PLATFORM_INTERFACES, NO_CELL): raw}


def reader(platform, captures):
    def read(command, timeout):
        for (read_id, cell), text in captures.items():
            if bindings.read_for(platform, read_id, cell).command == command:
                return text
        raise RuntimeError('fixture read unavailable')
    return read


def kept_run(tmp_path, platform, before, after, *tasks, with_baseline=True):
    """Baseline from `before`, one paired change, final read from `after`, then replay."""
    device = tasks[0]['host']
    ticks = itertools.count()
    document = baseline.collect(device, platform, reader(platform, before), now=lambda: 1 + next(ticks) / 1000)
    records = [{**item, 'sequence': number + 1, 'start_status': 'paired',
                'started_monotonic': 10.0 + number, 'ended_monotonic': 10.5 + number}
               for number, item in enumerate(tasks)]
    plan = planning.build_plan(records, HOSTVARS, baseline=[document] if with_baseline else None,
                               preservation_enabled=True,
                               sampling_policy=planning.SamplingPolicy(initial_delay=0))
    assert not plan.problems, plan.problems
    if with_baseline:
        assert 'rejected' not in plan.baseline[device], plan.baseline
    plan.run_id, plan.observation_started_at = 'acl-kept', 12
    pack = packs.for_platform(platform)
    observations = []
    for number, planned in enumerate(plan.reads):
        declared = bindings.read_for(planned.platform, planned.read_id, planned.cell)
        observations.append(Observation(planned.read, device, pack.name, pack.version, (
            Acquisition(0, declared.parse(after[(planned.read_id, planned.cell)]), timing(20 + number, 20.1 + number)),)))
    sealed = json.loads(json.dumps({**plan.to_dict(), 'digest': plan.digest()}))
    fragment = {'device': device, 'plan_digest': plan.digest(),
                'observations': [item.to_dict() for item in observations]}
    documents = [document] if with_baseline else []
    result = deciding.reconcile(sealed, [fragment], baseline=documents)
    # The plan is the one seal stores, so its claims must still match its intents.
    assert not [detail for _code, detail in result.problems if 'differ from their intents' in detail], result.problems
    body, _ = deciding.build_body_and_counts(sealed, [fragment, *documents])
    written = artifact.write(tmp_path / 'written', plan.run_id, result, body, {})
    assert written.path.is_file()
    replay = artifact.recomputed_result(result, body)
    assert replay['status'] == result.status and replay['failure_codes'] == result.codes
    assert replay['preservation'] == result.preservation
    return result, document


def by_peer(result):
    findings = result.preservation['findings']
    peers = [item['peer'] for item in findings]
    assert len(peers) == len(set(peers)), peers
    return {item['peer']: item for item in findings}


def baseline_keys(document, platform, read_id=f.LIST, cell=V4):
    """The list names the baseline read holds, so an absence assertion is never vacuous."""
    ref = next(item['read'] for item in document['reads'] if item['read_id'] == read_id and item['cell'] == cell.to_dict())
    value = next(item for item in document['observations'] if item['read'] == ref)['rounds'][0]['value']
    return set(value)


def same_task():
    return task(EOS, [{'grant': 'permit', 'protocol': 'ip', 'source': {'any': True}, 'destination': {'any': True}}],
                name='CONVERG_ACL_SAME')


def m1_task():
    return task(IOS, [ports(8080), ports(8081)], name='CONVERG_ACL_M1')


def m5_task():
    return task(IOS, [{**permit(), 'destination': {'any': True, 'port_protocol': {'eq': '22'}}}, deny(), ports(53, 'udp')],
                name='CONVERG_ACL_V4', state='replaced')


@pytest.mark.parametrize('before,status', [('pe3', 'REFUTED'), ('pe1', 'KEPT')])
def test_eos_unnamed_list_keeps_its_entries(tmp_path, before, status):
    # P-E3 appended entry 60 to CONVERG_ACL_V4; P-E9 holds the P-E1 list and adds CONVERG_ACL_SAME.
    result, document = kept_run(tmp_path, EOS, eos_reads(before), eos_reads('pe9'), same_task())
    assert EOS_SYSTEM in baseline_keys(document, EOS)
    findings = by_peer(result)
    assert set(findings) == {'CONVERG_ACL_V4'}
    finding = findings['CONVERG_ACL_V4']
    pair = finding['evidence']['fields']['entries']
    assert finding['status'] == status and finding['evidence_scope'] == 'endpoints'
    assert finding['category'] == 'acl' and finding['afi'] == 'ipv4'
    if status == 'REFUTED':
        assert finding['claim'] == 'configuration_kept'
        assert finding['detail'].startswith('entries changed from ')
        assert [entry['seq'] for entry in pair['baseline']] == [10, 20, 30, 40, 50, 60]
        assert [entry['seq'] for entry in pair['read']] == [10, 20, 30, 40, 50]
        assert result.status == 'FAIL' and result.codes == ['PRESERVATION_REFUTED']
        assert result.preservation['counts']['refuted'] == 1
    else:
        assert finding['claim'] == 'equal_at_baseline_and_read'
        assert pair['baseline'] == pair['read'] and len(pair['read']) == 5
        assert result.status == 'PASS' and result.preservation['counts']['kept'] == 1


def test_named_list_is_decided_by_its_obligation(tmp_path):
    # P-E3 appended an https entry to CONVERG_ACL_V4, and the play names that list.
    added = task(EOS, [{'grant': 'permit', 'protocol': 'tcp', 'source': {'any': True},
                        'destination': {'any': True, 'port_protocol': {'eq': '443'}}}], name='CONVERG_ACL_V4')
    result, _ = kept_run(tmp_path, EOS, eos_reads('pe1'), eos_reads('pe3'), added)
    assert result.status == 'PASS', result.summary
    assert result.preservation['findings'] == []
    assert {'device': 'eos-01', 'cell': {'afi': 'ipv4'}, 'key': 'CONVERG_ACL_V4'} in result.preservation['context']['subjects']
    assert result.preservation['context']['excluded'] == {'eos-01': ['CONVERG_ACL_V4']}


def test_named_list_unchanged_by_a_faulty_module_fails_on_the_obligation_only(tmp_path):
    # M2: eos_acls replaced with the order reversed; the device kept the old order.
    reversed_order = task(EOS, [
        {'grant': 'permit', 'protocol': 'ip', 'source': {'subnet_address': '192.0.2.0/24'}, 'destination': {'any': True}},
        {'grant': 'deny', 'protocol': 'ip', 'source': {'host': '192.0.2.1'}, 'destination': {'any': True}}],
        name='CONVERG_ACL_ORD', state='replaced')
    result, _ = kept_run(tmp_path, EOS, eos_reads('m2_before'), eos_reads('m2_after'), reversed_order)
    assert result.status == 'FAIL' and result.codes == ['STATE_MISMATCH']
    assert result.preservation['findings'] == []


@pytest.mark.parametrize('play,changed', [('m1', 'CONVERG_ACL_V4'), ('m5', None)])
def test_ios_unnamed_edit_and_implicit_lists(tmp_path, play, changed):
    # M5 replaced CONVERG_ACL_V4 with three entries. Naming M1 leaves the edited list unnamed.
    result, document = kept_run(tmp_path, IOS, ios_reads('m1b'), ios_reads('m5'), m1_task() if play == 'm1' else m5_task())
    assert IOS_IMPLICIT in baseline_keys(document, IOS)
    findings = by_peer(result)
    assert IOS_IMPLICIT not in findings and IOS_IMPLICIT not in json.dumps(result.preservation)
    named = 'CONVERG_ACL_M1' if play == 'm1' else 'CONVERG_ACL_V4'
    assert named not in findings
    assert {'88', '89', '1300', '2000', 'CONVERG_ACL_ORD', 'CV/SLASH'} <= set(findings)
    for peer, finding in findings.items():
        assert finding['status'] == ('REFUTED' if peer == changed else 'KEPT'), finding
    if changed:
        assert findings[changed]['claim'] == 'configuration_kept'
        pair = findings[changed]['evidence']['fields']['entries']
        assert len(pair['baseline']) == 13 and len(pair['read']) == 3
        assert result.status == 'FAIL' and result.codes == ['PRESERVATION_REFUTED']
    else:
        assert result.status == 'PASS', result.summary


def test_resequenced_unnamed_list_is_a_change(tmp_path):
    # N-I2: `resequence 100 5` on CONVERG_ACL_V4 kept every entry text. The play names CONVERG_ACL_ORD.
    ordered = task(IOS, [{'grant': 'deny', 'protocol': 'ip', 'source': {'host': '192.0.2.1'}, 'destination': {'any': True}},
                         {'grant': 'permit', 'protocol': 'ip', 'source': {'address': '192.0.2.0', 'wildcard_bits': '0.0.0.255'},
                          'destination': {'any': True}}], name='CONVERG_ACL_ORD', state='replaced')
    result, _ = kept_run(tmp_path, IOS, ios_reads('ni1'), ios_reads('ni2'), ordered)
    findings = by_peer(result)
    refuted = [peer for peer, item in findings.items() if item['status'] == 'REFUTED']
    assert refuted == ['CONVERG_ACL_V4'] and 'CONVERG_ACL_ORD' not in findings
    pair = findings['CONVERG_ACL_V4']['evidence']['fields']['entries']
    unsequenced = [[{key: value for key, value in entry.items() if key != 'seq'} for entry in side]
                   for side in (pair['baseline'], pair['read'])]
    assert unsequenced[0] == unsequenced[1]
    assert pair['read'][0]['seq'] == 100 and pair['baseline'][0]['seq'] == 10
    assert 'user lists must keep entries and sequence numbers unless the play sets them' in result.preservation['scope']
    assert result.codes == ['PRESERVATION_REFUTED']


def test_scope_names_the_lists_left_out_of_the_comparison(tmp_path):
    # P-E9 adds the unnamed CONVERG_ACL_SAME to the P-E1 lists; both reads carry the system list.
    result, document = kept_run(tmp_path, EOS, eos_reads('pe1'), eos_reads('pe9'), task(EOS, [permit(20), deny(30)]))
    assert EOS_SYSTEM in baseline_keys(document, EOS)
    finding, = result.preservation['findings']
    assert finding['peer'] == 'CONVERG_ACL_SAME' and finding['claim'] == 'created_during_window'
    assert 'entries' not in finding['evidence']['fields'] and result.preservation['counts']['kept'] == 0
    assert EOS_SYSTEM not in json.dumps(result.preservation['findings'])
    for text in (result.preservation['scope'], result.summary):
        assert 'system lists are not compared' in text
        assert 'lists created during the change are not compared' in text
    assert result.status == 'PASS', result.summary


def test_resequence_of_a_named_list_is_decided_by_its_obligation(tmp_path):
    # N-E2 resequenced CONVERG_ACL_V4 on EOS; the play names the list without sequence numbers.
    result, _ = kept_run(tmp_path, EOS, eos_reads('pe1'), eos_reads('ne2'), task(EOS, [permit(), deny()]))
    assert result.status == 'PASS', result.summary
    assert result.preservation['findings'] == []


def test_unnamed_list_deleted_during_the_window(tmp_path):
    # P-E2's CONVERG_ACL_STD was removed before P-E1 created CONVERG_ACL_V4, which the play names.
    result, _ = kept_run(tmp_path, EOS, eos_reads('pe2'), eos_reads('pe1'), task(EOS, [permit(20), deny(30)]))
    finding, = result.preservation['findings']
    assert finding['peer'] == 'CONVERG_ACL_STD'
    assert finding['status'] == 'REFUTED' and finding['claim'] == 'present_before_implies_present_after'
    assert result.status == 'FAIL' and result.codes == ['PRESERVATION_REFUTED']


def test_named_deletion_is_not_a_finding_and_names_its_gap(tmp_path):
    # eos_acls deleted is not a supported state; the named list still leaves the comparison.
    removal = task(EOS, [], name='CONVERG_ACL_STD', state='deleted')
    result, _ = kept_run(tmp_path, EOS, eos_reads('pe2'), eos_reads('pe1'), task(EOS, [permit(20), deny(30)]), removal)
    assert result.preservation['findings'] == []
    assert 'CONVERG_ACL_STD' in result.preservation['context']['excluded']['eos-01']
    assert '1 unclaimed task' in result.summary


@pytest.mark.parametrize('named,status', [(('Gi3',), 'FAIL'), (('Gi3', 'Gi4'), 'PASS')])
def test_unnamed_interface_keeps_its_slots(tmp_path, named, status):
    # A3 attached CV_IN and CV6_IN on Gi3, and CV_NODEF and CV_IN on Gi4.
    slots = {'Gi3': {'ipv4_in': 'CV_IN', 'ipv6_in': 'CV6_IN'}, 'Gi4': {'ipv4_in': 'CV_NODEF', 'ipv4_out': 'CV_IN'}}
    play = attachment_task(IOS, [interface(name, **slots[name]) for name in named])
    result, _ = kept_run(tmp_path, IOS, slot_reads('before'), slot_reads('after'), play)
    findings = by_peer(result)
    assert 'GigabitEthernet3' not in findings
    assert {'Loopback0', 'GigabitEthernet1', 'GigabitEthernet2', 'GigabitEthernet5'} <= set(findings)
    assert result.status == status, result.summary
    if status == 'FAIL':
        finding = findings['GigabitEthernet4']
        assert finding['status'] == 'REFUTED' and finding['claim'] == 'configuration_kept'
        assert finding['detail'] == 'ipv4_in changed from null to "CV_NODEF".'
        assert finding['evidence']['fields']['ipv4_out'] == {'baseline': None, 'read': 'CV_IN'}
        assert result.codes == ['PRESERVATION_REFUTED']
    else:
        assert 'GigabitEthernet4' not in findings
    assert all(item['status'] == 'KEPT' for peer, item in findings.items() if peer != 'GigabitEthernet4')


def test_unchanged_baseline_compares_every_unnamed_list(tmp_path):
    # M1b repeated the M1 merge; the device answered both runs with identical reads.
    result, _ = kept_run(tmp_path, IOS, ios_reads('m1a'), ios_reads('m1b'), m1_task())
    counts = result.preservation['counts']
    assert result.status == 'PASS', result.summary
    assert counts['kept'] == 12 and counts['refuted'] == 0 and counts['unknown'] == 0
    assert all(item['claim'] == 'equal_at_baseline_and_read' for item in result.preservation['findings'])
    assert '12 subjects with configuration equal at the baseline and final read' in result.summary


def test_without_a_baseline_the_entries_are_not_claimed(tmp_path):
    result, _ = kept_run(tmp_path, IOS, ios_reads('m1b'), ios_reads('m5'), m1_task(), with_baseline=False)
    assert result.status == 'PASS' and result.preservation['findings'] == []
    assert 'kept' not in result.preservation['counts']
    assert 'no baseline; add the converg.verify.baseline play before the first change' in result.summary


@pytest.mark.parametrize('platform', [IOS, EOS])
def test_catalogue_names_why_acl_removal_states_are_refused(platform):
    action = 'cisco.ios.ios_acls' if platform == IOS else 'arista.eos.eos_acls'
    line = next(line for line in catalogue.render('acl').splitlines() if f'| {action} |' in line)
    assert 'deleted: List and entry removal need absence claims; they land with the ACL absence pass.' in line
    assert 'overridden: Override removes every unnamed list; proving that needs absence claims.' in line
    assert 'no reason declared' not in line
