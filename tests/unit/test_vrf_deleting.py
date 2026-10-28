"""Deletion boundary regressions. Supporting member reads are explicitly synthetic."""
import hashlib
import json
from dataclasses import replace

import pytest
from ansible_collections.converg.verify.plugins.plugin_utils import bindings, engine
from ansible_collections.converg.verify.plugins.plugin_utils import contract as c
from ansible_collections.converg.verify.plugins.plugin_utils.bindings import eos_vrf, ios_vrf
from ansible_collections.converg.verify.plugins.plugin_utils.facts import FactIndex
from ansible_collections.converg.verify.plugins.plugin_utils.packs.base import PackError
from ansible_collections.converg.verify.plugins.plugin_utils.records import Observation
from test_vrf_categories import FIXTURES, OLD, captures
from test_vrf_kept import MEMBER, TABLE_READ, kept_run, statuses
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
from vrf_address_support import l3_task

DELETION = FIXTURES / 'vrf-captures-2026-10-28'
OLD_IOS_PROJECTIONS = json.loads((FIXTURES / 'ios-vrf-projection-901ceb9.json').read_text())
IOS_PROJECTIONS = json.loads((FIXTURES / 'ios-vrf-projection-2026-10-28.json').read_text())


@pytest.mark.parametrize('name', sorted(IOS_PROJECTIONS))
def test_ios_projection_bytes_unchanged(name, monkeypatch):
    # The only successful projection change from 901ceb9 is the description digest.
    expected = IOS_PROJECTIONS[name]
    raw = (FIXTURES / name).read_text()
    if 'error' in expected:
        with pytest.raises(PackError) as caught:
            ios_vrf.parse_table_evidence(raw)
        assert str(caught.value) == expected['error']
        assert 'error' in OLD_IOS_PROJECTIONS[name]
    else:
        result = ios_vrf.parse_table_evidence(raw)
        wire = json.dumps(result.value, sort_keys=True, separators=(',', ':')).encode()
        assert hashlib.sha256(wire).hexdigest() == expected['sha256']
        digest = ios_vrf.f.description_digest
        with monkeypatch.context() as previous:
            previous.setattr(ios_vrf.f, 'description_digest', lambda text: text)
            old = ios_vrf.parse_table_evidence(raw)
        old_wire = json.dumps(old.value, sort_keys=True, separators=(',', ':')).encode()
        assert hashlib.sha256(old_wire).hexdigest() == OLD_IOS_PROJECTIONS[name]['sha256']
        for record in old.value['vrfs'].values():
            if record['description'] is not None:
                record['description'] = digest(record['description'])
        assert result.value == old.value
        assert result.unreadable == old.unreadable


@pytest.mark.parametrize('round_number,deleted', [(16, False), (17, True)])
def test_eos_deletion_decoded(round_number, deleted):
    value = eos_vrf.parse_table_evidence((DELETION / f'VE-r{round_number:03}.json').read_text()).value
    assert value['vrfs']['CV_DEL']['being_deleted'] is deleted


@pytest.mark.parametrize('kind', ['vrf_interface.member', 'vrf_interface.routed'])
def test_deleting_eos_parent_cannot_satisfy_member_or_routed(tmp_path, kind):
    # SYNTHETIC mixed reads: retain a configured, addressed member and its route
    # while the exact VE round 17 table reports deletion. This is not a lab capture
    # of concurrent interface state. It exercises each row's deletion dependency.
    raw = {command.replace('CV_A', 'CV_DEL'): text.replace('CV_A', 'CV_DEL').replace('Loopback101', 'Loopback150')
           for command, text in captures('eos').items()}
    before = {**raw, 'show vrf | json': (DELETION / 'VE-r016.json').read_text()}
    after = {**raw, 'show vrf | json': (DELETION / 'VE-r017.json').read_text()}
    result, plan = kept_run(tmp_path, 'eos', before, after, member_task('eos', 'Loopback150', 'CV_DEL'))
    observed = statuses(result, plan, kind)
    assert observed and 'met' not in observed, (kind, observed, result.status, result.codes)


def parent_reads(vendor):
    # SYNTHETIC support reads retain CV_A's interface and route under the deleting
    # parent's name. Only the parent table payload is an unchanged device capture.
    name = 'CV_B' if vendor == 'ios' else 'CV_DEL'
    raw = {command.replace('CV_A', name): text.replace('CV_A', name)
           for command, text in captures(vendor).items()}
    if vendor == 'ios':
        before = (OLD / 'LI7del__ios__002__LI7del-before-vrf-detail.txt').read_text()
        after = (OLD / 'LI7del__ios__006__LI7del-r001-1-show-vrf-detail.txt').read_text()
    else:
        before, after = ((DELETION / f'VE-r{n:03}.json').read_text() for n in (16, 17))
    return name, {**raw, TABLE_READ[vendor]: before}, {**raw, TABLE_READ[vendor]: after}


@pytest.mark.parametrize('vendor', ['ios', 'eos'])
@pytest.mark.parametrize('variant', ['unknown', 'holds'])
@pytest.mark.parametrize('credited', [True, False])
@pytest.mark.parametrize('evidence', ['deleting', 'missing', 'unreadable'])
def test_parent_evidence_precedes_route_credit(tmp_path, monkeypatch, vendor, variant, credited, evidence):
    name, before, after = parent_reads(vendor)
    if not credited:
        command = 'show ip interface' + (' | json' if vendor == 'eos' else '')
        after[command] = ios_unaddressed('Loopback101') if vendor == 'ios' else eos_unaddressed('Loopback101')
        four, six = (IOS_EMPTY, IOS_MISSING6) if vendor == 'ios' else (EOS_EMPTY, EOS_TABLE6)
        after.update(connected(vendor, four.read_text().replace('CV_A', name), six.read_text().replace('CV_A', name), vrf=name))
    if evidence != 'deleting':
        original = bindings.read_for

        def parse(raw):
            module = ios_vrf if vendor == 'ios' else eos_vrf
            parsed = module.parse_table_evidence(raw)
            value = dict(parsed.value)
            if evidence == 'missing':
                value['vrfs'] = {key: record for key, record in value['vrfs'].items() if key != name}
                value['address_families'] = {key: record for key, record in value['address_families'].items() if key != name}
                return c.ParseResult(value)
            return c.ParseResult(value, (*parsed.unreadable, c.Unreadable(name, frozenset({'being_deleted'}),
                                                                         'uncertified_name', 'synthetic unreadable parent', 'a readable parent state')))

        def read_for(*args, **kwargs):
            read = original(*args, **kwargs)
            return replace(read, parse=parse) if read.read_id == 'vrf.table' else read

        monkeypatch.setattr(bindings, 'read_for', read_for)
    tasks = [member_task(vendor, 'Loopback101', name)]
    if variant == 'holds':
        tasks.append(l3_task(vendor, ipv4=[{'address': MEMBER[vendor]}]))
    result, plan = kept_run(tmp_path, vendor, before, after, *tasks)
    assert len(plan.obligations) == (2 if vendor == 'ios' else 3) + int(variant == 'holds')
    assert statuses(result, plan, 'vrf_interface.member') == ['failed']
    assert statuses(result, plan, 'vrf_interface.routed') == ['failed']
    if evidence != 'deleting':
        ids = {item.obligation_id for item in plan.obligations if item.category == 'vrf_interface' and item.kind != 'vrf_interface.address'}
        assert all(item.code == 'EVIDENCE_UNAVAILABLE' for item in result.findings if item.obligation_id in ids)
    routed = next(item for item in plan.obligations if item.kind == 'vrf_interface.routed')
    assert routed.rows[0].field == ('connected_or_unaddressed' if variant == 'holds' else 'connected_prefix_present')
    assert any(read.read_id == 'vrf.table' for read in plan.reads)
    body = json.loads((tmp_path / 'written/converg-vrf-kept.json').read_text())
    index = FactIndex(plan.reads, [Observation(**item) for item in body['observations']], plan.obligations)
    for item in plan.obligations:
        if item.kind not in ('vrf_interface.member', 'vrf_interface.routed'):
            continue
        fact = index.family(item.device, item.category, item.cell).get(item.subject)
        assert engine.evaluate_row(item.rows[0], fact).status is (
            c.RowStatus.REFUTED if evidence == 'deleting' else c.RowStatus.UNKNOWN)
    if vendor == 'ios':
        assert not any(item.category == 'vrf' for item in plan.obligations)


def test_unknown_eos_state_remains_unreadable():
    raw = json.loads((DELETION / 'VE-r016.json').read_text())
    raw['vrfs']['CV_DEL']['vrfState'] = 'unexpected-state'
    parsed = eos_vrf.parse_table_evidence(json.dumps(raw))
    assert 'state' not in parsed.value['vrfs']['CV_DEL']
    assert any(part.key == 'CV_DEL' and 'state' in part.fields for part in parsed.unreadable)
