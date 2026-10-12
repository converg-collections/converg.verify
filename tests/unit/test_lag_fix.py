"""Capture-derived regressions for member isolation, read shape and preservation."""
from dataclasses import replace

import pytest
from ansible_collections.converg.verify.plugins.plugin_utils import bindings, engine, spool
from ansible_collections.converg.verify.plugins.plugin_utils import contract as c
from ansible_collections.converg.verify.plugins.plugin_utils.categories import lag
from test_lag_category import (
    EOS,
    IOS,
    captures,
    clean_spool,  # noqa: F401
    f,
    item,
    plan_for,
    publish,
)


def decoded(platform, texts):
    device = 'ios-01' if platform == IOS else 'eos-01'
    parsed = {rid: bindings.read_for(platform, rid, lag.CELL).parse(text) for rid, text in texts.items()}
    return lag.decode(device, {rid: getattr(value, 'value', value) for rid, value in parsed.items()},
                      unreadable={rid: getattr(value, 'unreadable', ()) for rid, value in parsed.items()})


@pytest.mark.parametrize('platform', [IOS, EOS])
def test_mode_disagreement_is_local(monkeypatch, tmp_path, platform):
    healthy, changed = ('GigabitEthernet3', 'GigabitEthernet4') if platform == IOS else ('Ethernet2', 'Ethernet3')
    texts = captures(platform)
    before = decoded(platform, texts)
    # SYNTHETIC: change only the second captured member's configuration mode.
    prefix, block = texts[f.PLATFORM_INTERFACES_READ].split('interface ' + changed)
    texts[f.PLATFORM_INTERFACES_READ] = prefix + 'interface ' + changed + block.replace('mode active', 'mode passive')
    after = decoded(platform, texts)
    assert len(after.records) == len(before.records)
    for old in before.records:
        new = after.get(old.subject)
        if old.subject.key != changed:
            assert new == old
            continue
        assert new.unreadable == old.unreadable | {'mode', 'mode_source'}
        assert 'mode' not in new.values and 'mode_source' not in new.values
        assert new.unreadable_reasons == {'mode': 'sources_disagree', 'mode_source': 'sources_disagree'}
        assert 'mode_unreadable_reason' not in new.values
        assert all(field.name != 'mode_unreadable_reason' for field in new.fields)
        assert new.values == {
            key: value for key, value in old.values.items() if key not in {'mode', 'mode_source'}}
    claims = [item(platform, 'member.mode', changed, {'mode': 'passive'}),
              replace(item(platform, 'member.mode', healthy, {'mode': 'active'}), obligation_id='0000000000000002'),
              replace(item(platform, 'member.bundled', healthy, {'mode': 'active'}), obligation_id='0000000000000003')]
    for claim in claims:
        for row in claim.rows:
            outcome = engine.evaluate_row(row, after.get(row.subject))
            assert outcome.status is (c.RowStatus.UNKNOWN if claim.peer == changed else c.RowStatus.PROVEN)
            if claim.peer == changed:
                assert outcome.reason == 'sources_disagree'
    plan = plan_for(monkeypatch, platform, claims)
    result, _ = publish(monkeypatch, tmp_path, plan, texts, 'FAIL', platform + '-mode-disagreement')
    assert 'EVIDENCE_UNAVAILABLE' in result.codes
    assert 'INTEGRITY_FAILED' not in result.codes
    assert 'unreadable (sources_disagree)' in result.summary
    assert {finding.obligation_id: finding.status for finding in result.findings} == {
        claims[0].obligation_id: 'failed', claims[1].obligation_id: 'met', claims[2].obligation_id: 'met'}
    spool.close_run()
    recovery_plan = plan_for(monkeypatch, platform, [item(platform, 'member.mode', changed, {'mode': 'active'})])
    retained, _ = publish(monkeypatch, tmp_path / 'recovery', recovery_plan, texts, 'FAIL',
                          platform + '-retained-mode-disagreement', later_texts=captures(platform))
    assert 'unreadable (sources_disagree)' in retained.summary


def test_ios_ethernet_member_uses_ios_fields(monkeypatch, tmp_path):
    # SYNTHETIC: rename the captured IOS member consistently, preserving IOS read structure.
    texts = {rid: text.replace('GigabitEthernet3', 'Ethernet0/1').replace('Gi3', 'Et0/1')
             for rid, text in captures(IOS).items()}
    family = decoded(IOS, texts)
    fact = family.get(c.SubjectKey('ios-01', lag.CELL, 'Ethernet0/1'))
    assert fact.values['configured_bundle'] == 'Port-channel5'
    assert fact.values['actor_port_priority'] == 32768
    assert fact.values['actor_oper_key'] == 5
    assert fact.values['actor_synchronization'] is True
    assert fact.values['rate'] == 'slow'
    assert fact.values['partner_fresh'] is True
    assert fact.values['mode'] == 'active'
    claims = [item(IOS, 'member.present', 'Ethernet0/1', {'bundle': 'Port-channel5'}),
              item(IOS, 'member.bundled', 'Ethernet0/1', {'mode': 'active'}),
              item(IOS, 'member.mode', 'Ethernet0/1', {'mode': 'active'}),
              item(IOS, 'partner.in_sync', 'Ethernet0/1', {})]
    claims = [replace(claim, obligation_id=f'{number:016x}') for number, claim in enumerate(claims, 1)]
    plan = plan_for(monkeypatch, IOS, claims)
    publish(monkeypatch, tmp_path, plan, texts, 'PASS', 'ios-ethernet-shape')
    # The IOS age rule still applies to Ethernet-named members.
    texts[f.LACP_NEIGHBOR_READ] = texts[f.LACP_NEIGHBOR_READ].replace('25s', '999s')
    aged = decoded(IOS, texts).get(fact.subject)
    assert aged.values['partner_fresh'] is False


@pytest.mark.parametrize('platform', [IOS, EOS])
def test_preservation_population_excludes_bundles_and_system(monkeypatch, tmp_path, platform):
    texts = captures(platform)
    family = decoded(platform, texts)
    kinds = set()
    for fact in family.records:
        kinds.add(fact.values['kind'])
        scope = c.Scope(fact.subject.device, fact.subject.cell, lag.CATEGORY.preservation.population)
        selected = engine.scope_members(scope, c.FamilyFacts((fact,)))
        assert selected == ((fact,) if fact.values['kind'] == 'member' else ())
    assert kinds == {'member', 'bundle', 'system'}
    healthy = 'GigabitEthernet3' if platform == IOS else 'Ethernet2'
    plan = plan_for(monkeypatch, platform, [item(platform, 'member.bundled', healthy, {'mode': 'active'})], True)
    result, _ = publish(monkeypatch, tmp_path, plan, texts, 'PASS', platform + '-member-population')
    expected = ({'GigabitEthernet3': 'HEALTHY_AT_READ', 'GigabitEthernet4': 'UNKNOWN'} if platform == IOS
                else {'Ethernet2': 'HEALTHY_AT_READ', 'Ethernet3': 'UNKNOWN'})
    assert {finding['peer']: finding['status'] for finding in result.preservation['findings']} == expected
    assert all(finding['evidence']['fields']['kind'] == 'member' for finding in result.preservation['findings'])
