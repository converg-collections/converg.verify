"""Preservation openings claim only the domains supported by window evidence."""
from copy import deepcopy
from dataclasses import replace

import pytest
from ansible_collections.converg.verify.plugins.plugin_utils import (
    bindings,
    categories,
    obligations,
    preservation,
)
from ansible_collections.converg.verify.plugins.plugin_utils.bindings import ios_bgp
from ansible_collections.converg.verify.plugins.plugin_utils.categories import bgp
from ansible_collections.converg.verify.plugins.plugin_utils.contract import AssertionSet
from ansible_collections.converg.verify.plugins.plugin_utils.records import Obligation, ReadInstance
from sealed_plans import relabelled_omega
from test_deciding import seal
from test_observed_values import published
from test_preservation import integrated
from test_structured_expected import clean_spool  # noqa: F401

pytestmark = pytest.mark.usefixtures('synthetic_negative_witness')


@pytest.mark.parametrize('state,seconds,status,clause', [
    ('Established', 100, 'PRESERVED', 'preservation proven for 1 session'),
    ('Idle', 100, 'PRESERVED', '1 vacuous: not Established throughout the window'),
    ('Established', 25, 'HEALTHY_AT_READ', '1 healthy at the final read'),
    ('Established', 5, 'REESTABLISHED', '1 re-established during the change window'),
    ('Idle', 25, 'UNKNOWN', '1 not proven'),
    ('Idle', 5, 'REFUTED', '1 refuted'),
], ids=['preserved', 'vacuous', 'healthy', 'reestablished', 'unknown', 'refuted'])
def test_preservation_opening_publication(tmp_path, monkeypatch, state, seconds, status, clause):
    _, plan, fragment = integrated(state, seconds)
    result = published(tmp_path, monkeypatch, plan, [fragment])
    assert result.codes == (['PRESERVATION_REFUTED'] if status == 'REFUTED' else [])
    assert [finding['status'] for finding in result.preservation['findings']] == [status]
    scope = preservation.summary_scope(result.preservation)
    assert scope.startswith('preservation proven for ' if status == 'PRESERVED' else 'preservation evaluated for ')
    assert clause in scope
    assert scope in result.summary
    assert 'deletions not covered on ios-01: no baseline; add the converg.verify.baseline play' in scope
    assert scope.endswith('; not covered: other cells, other devices')
    if status != 'PRESERVED':
        assert 'preservation proven for' not in result.summary


def test_empty_findings_do_not_claim_proof(tmp_path, monkeypatch):
    _, plan, fragment = integrated()
    for acquisition in fragment['observations'][0]['rounds']:
        del acquisition['value']['neighbors']['10.100.0.3']
    result = published(tmp_path, monkeypatch, plan, [fragment])
    assert result.status == 'PASS'
    assert result.preservation['findings'] == []
    assert preservation.summary_scope(result.preservation).startswith('preservation evaluated for sessions')
    assert 'preservation proven for' not in result.summary


def mixed_case(monkeypatch, seconds):
    _, plan, fragment = integrated()
    read_id = 'probe.summary'

    def decode(device, values, cell, unreadable=None):
        return bgp.decode(device, {'bgp.summary': values[read_id]}, cell, unreadable)

    def omega(intents):
        # The probe derives the session claim of its intent from its own summary, with no timer.
        for claim in relabelled_omega('probe', {bgp.SESSION_ESTABLISHED})(intents):
            claim = replace(claim, expected={name: value for name, value in claim.expected.items()
                                             if name != 'graceful_timer'})
            yield replace(claim, rows=bgp.rows_for(claim))

    category = replace(bgp.CATEGORY, name='probe', decode=decode, omega=omega,
                       kinds=tuple(replace(kind, reads=(read_id,)) for kind in bgp.CATEGORY.kinds),
                       preservation=replace(bgp.CATEGORY.preservation, describe=lambda cell, count: (
                           ('probe sessions' if count is None else f'{count} probe sessions') + ' in default vrf')))
    # This separate synthetic category has one summary source, not IOS timer semantics.
    binding = replace(ios_bgp.BINDING, category='probe', kind_reads={}, kind_fields={},
                      reads=(replace(ios_bgp.BINDING.reads[0], read_id=read_id),))
    monkeypatch.setitem(categories.REGISTRY, 'probe', category)
    monkeypatch.setitem(bindings.REGISTRY, ('probe', binding.platform), binding)
    declared = binding.reads[0]
    monkeypatch.setitem(bindings._READ_REGISTRY, (binding.platform, read_id, declared.cell), declared)
    read = ReadInstance.create('ios-01', binding.platform, read_id, bgp.CELL, {}, declared.command)
    original = next(Obligation(**item) for item in plan['obligations'] if item['kind'] == bgp.SESSION_ESTABLISHED)
    plan['intents'].append({**plan['intents'][0], 'category': 'probe'})
    (item,) = obligations.sealed([AssertionSet.from_dict(plan['intents'][-1], category)], 3)
    item = replace(item, reads=(read.read,))
    plan['reads'].append(read.to_dict())
    plan['obligations'].append(item.to_dict())
    plan['preservation']['subjects'] = [original.subject.to_dict()]
    seal(plan)
    fragment['plan_digest'] = plan['digest']
    extra = deepcopy(fragment['observations'][0])
    extra['read'] = read.read
    for number, (first, detail, acquisition) in enumerate(zip(
            fragment['observations'][0]['rounds'], fragment['observations'][1]['rounds'], extra['rounds'], strict=True)):
        # Reads are sequential, with the sealed five-second interval between complete rounds.
        first['timing'].update(read_started_monotonic=16 + 8 * number, read_ended_monotonic=18 + 8 * number)
        detail['timing'].update(read_started_monotonic=18 + 8 * number, read_ended_monotonic=18 + 8 * number)
        acquisition['timing'].update(read_started_monotonic=18 + 8 * number, read_ended_monotonic=19 + 8 * number)
        acquisition['value']['neighbors']['10.100.0.3']['age']['seconds'] = seconds
    fragment['observations'].append(extra)
    return plan, [fragment]


@pytest.mark.parametrize('seconds', [5, 100])
def test_mixed_domain_opening_publication(tmp_path, monkeypatch, seconds):
    plan, fragments = mixed_case(monkeypatch, seconds)
    result = published(tmp_path, monkeypatch, plan, fragments)
    assert result.status == 'PASS'
    assert result.codes == []
    assert [f['status'] for f in result.preservation['findings']] == [
        'PRESERVED', 'PRESERVED' if seconds == 100 else 'REESTABLISHED']
    scope = preservation.summary_scope(result.preservation)
    bgp_phrase = '1 session present at read outside transcript intent in ipv4 unicast (default vrf)'
    if seconds == 100:
        assert scope.startswith(f'preservation proven for {bgp_phrase}; 1 probe sessions in default vrf over the change window;')
        assert 'preservation evaluated for' not in scope
    else:
        assert scope.startswith(f'preservation proven for {bgp_phrase} over the change window; '
                                'preservation evaluated for probe sessions in default vrf;')
        assert '1 re-established during the change window' in scope
    assert scope in result.summary


def test_zero_preserved_mixed_endpoints(tmp_path, monkeypatch):
    _, plan, fragment = integrated('Established', 25)
    _, _, unhealthy = integrated('Idle', 25)
    for acquisition, other in zip(fragment['observations'][0]['rounds'], unhealthy['observations'][0]['rounds']):
        acquisition['value']['neighbors']['10.100.0.4'] = deepcopy(other['value']['neighbors']['10.100.0.3'])
    result = published(tmp_path, monkeypatch, plan, [fragment])
    assert result.status == 'PASS'
    assert result.codes == []
    assert [f['status'] for f in result.preservation['findings']] == ['HEALTHY_AT_READ', 'UNKNOWN']
    scope = preservation.summary_scope(result.preservation)
    assert scope.startswith('preservation evaluated for sessions')
    assert '1 healthy at the final read' in scope and '1 not proven' in scope
    assert 'preservation proven for' not in result.summary
