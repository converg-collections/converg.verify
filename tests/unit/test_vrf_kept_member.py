"""A member play still compares the unnamed interfaces against a sealed baseline.

A member of a non-default VRF also seals a routed claim, whose connected reads are
parameterised and so never in a baseline. The family takes its baseline from the member
claim's reads; the final read stays the routed claim's. Every case runs the real path with
replay agreement (`test_vrf_kept.kept_run`). The SYNTHETIC final reads change one interface of
LI4-a-16 or LE1-14: its address removed (`ios_unaddressed`, `eos_unaddressed`) or its record
removed (`without`).
"""
import json
from dataclasses import replace

import pytest
from ansible_collections.converg.verify.plugins.plugin_utils import categories, preservation
from ansible_collections.converg.verify.plugins.plugin_utils.facts import FactIndex
from ansible_collections.converg.verify.plugins.plugin_utils.records import (
    Observation,
    ReadInstance,
)
from test_vrf_kept import (
    IP_READ,
    LOOPBACK0,
    MEMBER,
    by_peer,
    interface_reads,
    kept_inputs,
    kept_run,
    statuses,
    vrf_task,
)
from test_vrf_routed import EOS_IP, IOS_IP, eos_unaddressed, ios_unaddressed, member_task

ROUTED = 'vrf_interface.routed'
NO_BASELINE = 'no baseline; add the converg.verify.baseline play before the first change'
UNCOVERED = 'the baseline holds no read of this family\'s claims'


def stripped(vendor, name):
    """The captured reads with NAME's address removed; Loopback101 keeps its address and route."""
    raw = interface_reads(vendor, stripped=False)
    raw[IP_READ[vendor]] = ios_unaddressed(name) if vendor == 'ios' else eos_unaddressed(name)
    return raw


def without(vendor, name):
    """The captured reads with NAME gone from the address read, as after an out-of-band removal."""
    raw = interface_reads(vendor, stripped=False)
    if vendor == 'ios':
        out, skip = [], False
        for line in IOS_IP.read_text().splitlines(keepends=True):
            if line.strip() and not line.startswith(' '):
                skip = line.startswith(f'{name} is ')
            if not skip:
                out.append(line)
        raw[IP_READ[vendor]] = ''.join(out)
    else:
        payload = json.loads(EOS_IP.read_text())
        del payload['interfaces'][name]
        raw[IP_READ[vendor]] = json.dumps(payload, indent=4)
    assert raw[IP_READ[vendor]] != interface_reads(vendor, stripped=False)[IP_READ[vendor]]
    return raw


@pytest.mark.parametrize('vendor', ['ios', 'eos'])
def test_member_play_refutes_an_unnamed_interface_that_lost_its_address(tmp_path, vendor):
    result, plan = kept_run(tmp_path, vendor, interface_reads(vendor, stripped=False),
                            stripped(vendor, 'Loopback0'), member_task(vendor))
    assert any(item.kind == ROUTED for item in plan.obligations)
    findings = by_peer(result, 'vrf_interface')
    finding = findings['Loopback0']
    assert finding['status'] == 'REFUTED' and finding['claim'] == 'configuration_kept'
    assert finding['in_scope'] is True and finding['evidence_scope'] == 'endpoints'
    assert finding['evidence']['fields'] == {'ipv4': {'baseline': LOOPBACK0[vendor], 'read': None}}
    assert finding['detail'] == f'ipv4 changed from "{LOOPBACK0[vendor]}" to null.'
    assert findings['Loopback101']['status'] == 'KEPT'
    assert findings['Loopback101']['evidence']['fields']['ipv4'] == {'baseline': MEMBER[vendor], 'read': MEMBER[vendor]}
    assert statuses(result, plan, 'vrf_interface.member') == ['met']
    assert statuses(result, plan, ROUTED) == ['met']
    assert result.status == 'FAIL' and result.codes == ['PRESERVATION_REFUTED']
    assert result.preservation['counts']['kept'] > 0


@pytest.mark.parametrize('vendor', ['ios', 'eos'])
def test_member_play_reports_an_interface_deleted_out_of_band(tmp_path, vendor):
    result, plan = kept_run(tmp_path, vendor, interface_reads(vendor, stripped=False),
                            without(vendor, 'Loopback9'), member_task(vendor))
    finding = by_peer(result, 'vrf_interface')['Loopback9']
    assert finding['status'] == 'REFUTED' and finding['claim'] == 'present_before_implies_present_after'
    assert finding['detail'] == ('Loopback9 was present at the baseline and is absent at the final read; '
                                 'the transcript did not name it')
    assert statuses(result, plan, ROUTED) == ['met']
    assert result.status == 'FAIL' and result.codes == ['PRESERVATION_REFUTED']


def details(result):
    return [item['detail'] for item in result.preservation['findings'] if item['category'] == 'vrf_interface']


@pytest.mark.parametrize('vendor', ['ios', 'eos'])
def test_the_no_baseline_sentence_needs_a_missing_baseline(tmp_path, vendor):
    reads = interface_reads(vendor, stripped=False)
    sealed, _ = kept_run(tmp_path / 'sealed', vendor, reads, reads, member_task(vendor))
    assert details(sealed) and not any(NO_BASELINE in text or UNCOVERED in text for text in details(sealed))
    missing, _ = kept_run(tmp_path / 'missing', vendor, reads, reads, member_task(vendor), with_baseline=False)
    survivors = details(missing)
    assert survivors and all(NO_BASELINE in text for text in survivors)


def judged(plan, fragment, documents, absent=()):
    """Preservation findings for one device, with the baseline reads named in `absent` left out.

    The final reads, claims and policy are the sealed plan's own. Only the baseline given to
    the fact index is the test's: the documents the opening play collected, less `absent`.
    """
    observations = [Observation(**item) for item in fragment['observations']]
    before = []
    for document in documents:
        kept = [ReadInstance.from_dict(item) for item in document['reads'] if item['read_id'] not in absent]
        names = {read.read for read in kept}
        before.append((kept, [Observation(**item) for item in document['observations'] if item['read'] in names]))
    index = FactIndex(list(plan.reads), observations, plan.obligations, before or None)
    report = preservation.evaluate(plan.to_dict()['preservation'], sorted(plan.devices), index,
                                   plan.obligations, plan.sampling_policy)
    return [item for item in report['findings'] if item['category'] == 'vrf_interface']


@pytest.mark.parametrize('vendor', ['ios', 'eos'])
def test_a_family_the_baseline_does_not_cover_is_judged_as_without_one(vendor):
    # No accepted IOS or EOS plan reaches this branch: every routed claim comes with a member
    # claim whose reads the baseline holds. So the fact index gets the play's own baseline less
    # the interface read every claim of the interface family reads; the VRF family stays covered.
    reads, final = interface_reads(vendor, stripped=False), stripped(vendor, 'Loopback0')
    plays = (member_task(vendor), vrf_task(vendor, 'CV_A'))
    plan, _sealed, fragment, documents = kept_inputs(vendor, reads, final, *plays)
    assert {item.category for item in plan.obligations} == {'vrf', 'vrf_interface'}
    assert all('platform.interfaces' in {plan_read.read_id for plan_read in plan.reads if plan_read.read in item.reads}
               for item in plan.obligations if item.category == 'vrf_interface')
    assert 'Loopback0' in [item['peer'] for item in judged(plan, fragment, documents) if item['status'] == 'REFUTED']
    found = judged(plan, fragment, documents, absent={'platform.interfaces'})
    expected = judged(plan, fragment, [])
    assert found and all('baseline' not in item['evidence'] for item in found)
    assert not any(NO_BASELINE in item['detail'] for item in found)
    assert any(UNCOVERED in item['detail'] for item in found)
    for item in expected:
        item['detail'] = item['detail'].replace(NO_BASELINE, UNCOVERED)
    gaps = [item for item in found if item['peer'] is None]
    assert len(gaps) == 1 and gaps[0]['status'] == 'UNKNOWN'
    assert gaps[0]['exclusion_reason'] == 'population_undetermined'
    assert [item for item in found if item['peer'] is not None] == expected
    assert 'Loopback0' not in [item['peer'] for item in found if item['status'] == 'REFUTED']


def test_a_health_field_missing_from_the_baseline_decode_is_unknown(tmp_path, monkeypatch):
    # SYNTHETIC decode: the member claim's reads lose `protocol` and `ipv4`; the routed claim's keep them.
    category = categories.get('vrf_interface')

    def decode(device, values, cell, *, unreadable):
        family = category.decode(device, values, cell, unreadable=unreadable)
        if any(read.read_id.startswith('vrf.connected') for read in values.reads.values()):
            return family
        records = tuple(replace(record, values={key: value for key, value in record.values.items()
                                                if key not in ('protocol', 'ipv4')}) for record in family.records)
        return replace(family, records=records)

    monkeypatch.setitem(categories.REGISTRY, 'vrf_interface', replace(category, decode=decode))
    reads = interface_reads('ios', stripped=False)
    result, _ = kept_run(tmp_path, 'ios', reads, reads, member_task('ios'))
    findings = by_peer(result, 'vrf_interface')
    survivors = {peer: item for peer, item in findings.items() if peer != 'Loopback101'}
    assert survivors
    for item in survivors.values():
        assert item['status'] == 'UNKNOWN' and item['exclusion_reason'] == 'health_field_unreadable', item
        assert item['detail'] == 'Health field unreadable: protocol (field_unreadable); preservation is unknown.'
    assert result.preservation['counts']['kept'] == 0
    assert result.preservation['counts']['healthy_at_both_ends'] == 0
    assert preservation.NAMED_COUNT in result.preservation['counts']


@pytest.mark.parametrize('vendor', ['ios', 'eos'])
def test_an_unchanged_member_play_with_a_baseline_passes(tmp_path, vendor):
    reads = interface_reads(vendor, stripped=False)
    result, _ = kept_run(tmp_path, vendor, reads, reads, member_task(vendor))
    assert result.status == 'PASS' and result.codes == []
    assert result.preservation['counts']['refuted'] == 0 and result.preservation['counts']['kept'] > 0
