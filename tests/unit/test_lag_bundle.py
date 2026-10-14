"""IOS bundle reads and projected LACP controls through sealed plans and evidence."""
from copy import deepcopy
from dataclasses import replace

import pytest
from ansible_collections.converg.verify.plugins.plugin_utils import (
    bindings,
    classify,
    engine,
    planning,
)
from ansible_collections.converg.verify.plugins.plugin_utils import contract as c
from ansible_collections.converg.verify.plugins.plugin_utils.bindings import ios_lag
from ansible_collections.converg.verify.plugins.plugin_utils.categories import lag
from ansible_collections.converg.verify.plugins.plugin_utils.facts import ReadValues
from ansible_collections.converg.verify.plugins.plugin_utils.packs import interface_blocks
from ansible_collections.converg.verify.plugins.plugin_utils.packs.base import PackError
from ansible_collections.converg.verify.plugins.plugin_utils.records import ReadInstance
from test_lag_category import EOS, HOSTVARS, IOS, captures, f, item, plan_for, publish, raw, task


def member_plan(config=None):
    return planning.build_plan([task(IOS, 'lag_interfaces', config or [
        {'name': 'Po5', 'members': [{'member': 'Gi3', 'mode': 'active'}]}])], HOSTVARS, preservation_enabled=False)


def test_bundle_read_is_sealed_for_member_kinds():
    plan = member_plan()
    assert not plan.problems
    reads = [read for read in plan.reads if read.read_id == f.BUNDLE_MEMBERS_READ]
    assert len(reads) == 1
    assert reads[0].parameters == {'bundle': 'Port-channel5'}
    assert reads[0].command == 'show interfaces Port-channel5 etherchannel'
    for claim in plan.obligations:
        assert (reads[0].read in claim.reads) == (claim.kind in {'lag.member.mode', 'lag.member.bundled'})
    declaration = bindings.declared_read(IOS, f.BUNDLE_MEMBERS_READ)
    assert declaration is bindings.read_for(IOS, f.BUNDLE_MEMBERS_READ, lag.CELL)
    assert declaration is ios_lag.BUNDLE_MEMBERS
    assert callable(declaration.schema) and declaration.witnesses == ()


def test_bundle_parameter_tampering_never_builds_command():
    # The subject is deliberately also a valid bundle, to catch sourcing from key.
    subject = c.SubjectKey('ios-01', lag.CELL, 'Port-channel7')
    intent = engine.assert_named(lag.CATEGORY, bindings.get('lag', IOS), subject,
                                 {'bundle': 'Port-channel5', 'mode': 'active'}, 'merged')
    read = ios_lag.BUNDLE_MEMBERS
    assert read.arguments(subject, intent) == {'bundle': 'Port-channel5'}
    altered = replace(intent, assertions=tuple(
        replace(assertion, value='Port-channel5 | include x') if assertion.attribute == 'bundle' else assertion
        for assertion in intent.assertions))
    with pytest.raises(ValueError, match='outside its declared domain'):
        read.command_for(read.arguments(subject, altered), lag.CELL)
    rejected = member_plan([{'name': 'Port-channel5 | include x', 'members': [{'member': 'Gi3', 'mode': 'active'}]}])
    assert not any(read.read_id == f.BUNDLE_MEMBERS_READ for read in rejected.reads)


@pytest.mark.parametrize('value', ['Po5', 'port-channel5', 'Port-channel0', 'Port-channel256', 'Port-channel05', True, None])
def test_bundle_parameter_domain(value):
    assert not f.bundle_parameter(value)


def decoded(texts, bundles, overrides=None):
    instances, declarations, parts = {}, {}, {}
    for rid, text in texts.items():
        if rid == f.BUNDLE_MEMBERS_READ:
            continue
        read = bindings.read_for(IOS, rid, lag.CELL)
        instance = ReadInstance.create('ios-01', IOS, rid, lag.CELL, {}, read.command)
        value = overrides[rid] if overrides and rid in overrides else read.parse(text)
        instances[instance.read] = getattr(value, 'value', value)
        parts[instance.read] = getattr(value, 'unreadable', ())
        declarations[instance.read] = instance
    for name, text in bundles.items():
        read = ios_lag.BUNDLE_MEMBERS
        parameters = {'bundle': name}
        instance = ReadInstance.create('ios-01', IOS, read.read_id, lag.CELL, parameters, read.command_for(parameters, lag.CELL))
        value = read.parse(text)
        instances[instance.read] = getattr(value, 'value', value)
        parts[instance.read] = getattr(value, 'unreadable', ())
        declarations[instance.read] = instance
    values = ReadValues(instances, declarations)
    return lag.decode('ios-01', values, unreadable=ReadValues(parts, declarations))


def test_two_bundle_instances_join_by_sealed_parameter(monkeypatch, tmp_path):
    config = [
        {'name': 'Po5', 'members': [{'member': 'Gi3', 'mode': 'active'}]},
        {'name': 'Po6', 'members': [{'member': 'Gi7', 'mode': 'passive'}]},
    ]
    plan = member_plan(config)
    assert not plan.problems
    assert {read.command for read in plan.reads if read.read_id == f.BUNDLE_MEMBERS_READ} == {
        'show interfaces Port-channel5 etherchannel', 'show interfaces Port-channel6 etherchannel'}
    texts = captures(IOS)
    # SYNTHETIC: duplicate the captured summary and bundle onto a second identity.
    summary = texts[f.SUMMARY_READ]
    row = next(line for line in summary.splitlines() if 'Po5(' in line)
    second = row.replace('5\tPo5', '6\tPo6').replace('Gi3', 'Gi7').replace('Gi4', 'Gi8')
    texts[f.SUMMARY_READ] = summary.replace(row, row + '\n' + second).replace('in use: 1', 'in use: 2').replace('aggregators:           1', 'aggregators:           2')
    other = raw('ios_interfaces_po5_etherchannel.txt').replace('GigabitEthernet3', 'GigabitEthernet7') \
        .replace('GigabitEthernet4', 'GigabitEthernet8').replace('Mode: Active', 'Mode: Passive')
    family = decoded(texts, {'Port-channel5': texts[f.BUNDLE_MEMBERS_READ], 'Port-channel6': other})
    assert family.get(c.SubjectKey('ios-01', lag.CELL, 'GigabitEthernet3')).values['mode'] == 'active'
    assert family.get(c.SubjectKey('ios-01', lag.CELL, 'GigabitEthernet7')).values['mode'] == 'passive'
    from ansible_collections.converg.verify.plugins.plugin_utils import obligations
    claims = [claim for claim in plan.obligations if claim.kind == 'lag.member.mode']
    monkeypatch.setattr(obligations, 'derive', lambda intents: claims)
    plan = member_plan(config)
    assert not plan.problems
    plan.run_id, plan.observation_started_at = 'two-bundles', 0
    texts['show interfaces Port-channel6 etherchannel'] = other
    publish(monkeypatch, tmp_path, plan, texts, 'PASS', 'two-bundles')


@pytest.mark.parametrize('disagree', [False, True])
def test_bundle_mode_agreement(monkeypatch, tmp_path, disagree):
    texts = captures(IOS)
    if disagree:
        # SYNTHETIC: only this source disagrees with the captured actor/configuration.
        texts[f.BUNDLE_MEMBERS_READ] = texts[f.BUNDLE_MEMBERS_READ].replace('Mode: Active', 'Mode: Passive')
    family = decoded(texts, {'Port-channel5': texts[f.BUNDLE_MEMBERS_READ]})
    fact = family.get(c.SubjectKey('ios-01', lag.CELL, 'GigabitEthernet3'))
    outcome = engine.evaluate_row(item(IOS, 'member.mode', fact.subject.key, {'mode': 'active'}).rows[0], fact)
    assert outcome.status is (c.RowStatus.UNKNOWN if disagree else c.RowStatus.PROVEN)
    if disagree:
        assert outcome.reason == 'sources_disagree'
        assert fact.unreadable_reasons == {'mode': 'sources_disagree', 'mode_source': 'sources_disagree'}
    plan = plan_for(monkeypatch, IOS, [item(IOS, 'member.mode', fact.subject.key, {'mode': 'active'})])
    result, _ = publish(monkeypatch, tmp_path, plan, texts, 'FAIL' if disagree else 'PASS', 'bundle-mode-' + str(disagree))
    if disagree:
        assert 'unreadable (sources_disagree)' in result.summary


def test_static_bundle_read_agrees_with_the_static_round(monkeypatch, tmp_path):
    texts = captures(IOS)
    texts[f.SUMMARY_READ] = raw('lag_registered/ios_static_1.txt')
    texts[f.LACP_INTERNAL_READ] = raw('lag_registered/ios_static_2.txt')
    texts[f.PLATFORM_INTERFACES_READ] = raw('lag_registered/ios_static_0.txt')
    texts[f.BUNDLE_MEMBERS_READ] = raw('ios_interfaces_po5_etherchannel_static.txt')
    fact = decoded(texts, {'Port-channel5': texts[f.BUNDLE_MEMBERS_READ]}).get(
        c.SubjectKey('ios-01', lag.CELL, 'GigabitEthernet3'))
    assert 'member_state' not in fact.unreadable and fact.values['mode'] == 'on'
    claims = [item(IOS, 'member.bundled', 'GigabitEthernet3', {'mode': 'on'})]
    plan = plan_for(monkeypatch, IOS, claims)
    assert any(read.read_id == f.BUNDLE_MEMBERS_READ for read in plan.reads)
    publish(monkeypatch, tmp_path, plan, texts, 'PASS', 'static-bundled')


def test_bundle_refusal_is_not_an_empty_bundle():
    with pytest.raises(PackError, match='device refused'):
        ios_lag.BUNDLE_MEMBERS.parse('% Invalid input detected at marker')
    # Without that read the decoder still has the two established sources.
    family = decoded(captures(IOS), {})
    assert family.get(c.SubjectKey('ios-01', lag.CELL, 'GigabitEthernet3')).values['mode'] == 'active'


def test_bundle_state_disagreement_is_local():
    texts = captures(IOS)
    family = decoded(texts, {'Port-channel5': raw('ios_interfaces_po5_etherchannel_none_active.txt')})
    gi3 = family.get(c.SubjectKey('ios-01', lag.CELL, 'GigabitEthernet3'))
    assert 'member_state' in gi3.unreadable
    assert gi3.reason_for('member_state') == 'sources_disagree'
    claim = item(IOS, 'member.bundled', 'GigabitEthernet3', {'mode': 'active'})
    state_row = next(row for row in claim.rows if row.field == 'member_state')
    assert engine.evaluate_row(state_row, gi3) == c.RowOutcome(c.RowStatus.UNKNOWN, 'sources_disagree')
    assert 'member_state' not in family.get(c.SubjectKey('ios-01', lag.CELL, 'GigabitEthernet4')).unreadable
    bundle = family.get(c.SubjectKey('ios-01', lag.CELL, 'Port-channel5'))
    assert {'active_count', 'standby_count', 'max_bundle_effective'} <= bundle.unreadable


@pytest.mark.parametrize('summary,status', [
    ('ios_etherchannel_summary_hot_standby.txt', 'PASS'),
    ('lag_registered/ios_mode_1.txt', 'FAIL'),
    ('ios_etherchannel_summary_bndl_susp.txt', 'FAIL'),
])
def test_max_bundle_capture_rows(monkeypatch, tmp_path, summary, status):
    texts = captures(IOS, summary)
    texts[f.PLATFORM_INTERFACES_READ] = raw('ios_interfaces_section_po5_lacp.txt')
    plan = planning.build_plan([task(IOS, 'lacp_interfaces', [{'name': 'Po5', 'max_bundle': 1}])], HOSTVARS, preservation_enabled=False)
    assert not plan.problems
    plan.run_id, plan.observation_started_at = 'max-bundle', 0
    assert [row.field for claim in plan.obligations for row in claim.rows] == ['lacp_max_bundle', 'max_bundle_effective']
    assert not any(read.read_id == f.BUNDLE_MEMBERS_READ for read in plan.reads)
    result, body = publish(monkeypatch, tmp_path, plan, texts, status, 'max-' + status + '-' + summary.replace('/', '-'))
    if status == 'FAIL':
        assert 'active_count' in result.summary and 'standby_count' in result.summary
        assert 'max_bundle_effective' in str(body)


def test_max_bundle_hot_standby_uses_configured_count():
    texts = captures(IOS, 'ios_etherchannel_summary_hot_standby.txt')
    texts[f.PLATFORM_INTERFACES_READ] = raw('ios_interfaces_section_po5_lacp.txt')
    family = decoded(texts, {'Port-channel5': raw('ios_interfaces_po5_etherchannel_hot_standby.txt')})
    fact = family.get(c.SubjectKey('ios-01', lag.CELL, 'Port-channel5'))
    assert (fact.values['active_count'], fact.values['standby_count']) == (1, 1)
    assert fact.values['max_bundle_effective'] is True
    # SYNTHETIC: configured membership exceeds the summary. It must govern n.
    from unittest.mock import patch
    parsed = f.json_value(ios_lag.parse_bundle_members(raw('ios_interfaces_po5_etherchannel_hot_standby.txt')))
    parsed['configured'].append('GigabitEthernet9')
    parsed['members']['GigabitEthernet9'] = deepcopy(parsed['members']['GigabitEthernet3'])
    with patch.object(ios_lag, 'parse_bundle_members', return_value=parsed):
        changed = decoded(texts, {'Port-channel5': ''}).get(fact.subject)
    assert changed.values['max_bundle_effective'] is False


def test_max_bundle_above_member_count_uses_minimum():
    texts = captures(IOS, 'lag_registered/ios_mode_1.txt')
    # SYNTHETIC bound: k=3, n=2, both active; min(k,n)=2 is effective.
    texts[f.PLATFORM_INTERFACES_READ] = raw('ios_interfaces_section_po5_lacp.txt').replace('max-bundle 1', 'max-bundle 3')
    fact = decoded(texts, {}).get(c.SubjectKey('ios-01', lag.CELL, 'Port-channel5'))
    assert fact.values['max_bundle_effective'] is True


@pytest.mark.parametrize('source', ['missing', 'lacp max-bundle invalid'])
def test_max_bundle_projection_gap(monkeypatch, tmp_path, source):
    texts = captures(IOS, 'ios_etherchannel_summary_hot_standby.txt')
    texts[f.PLATFORM_INTERFACES_READ] = '' if source == 'missing' else 'interface Port-channel5\n ' + source + '\n'
    family = decoded(texts, {})
    fact = family.get(c.SubjectKey('ios-01', lag.CELL, 'Port-channel5'))
    claim = item(IOS, 'bundle.max_bundle', 'Port-channel5', {'max_bundle': 1})
    reason = 'field_unreadable' if source == 'missing' else 'unmodelled_kind'
    for row in claim.rows:
        assert engine.evaluate_row(row, fact) == c.RowOutcome(c.RowStatus.UNKNOWN, reason)
    plan = plan_for(monkeypatch, IOS, [claim])
    result, _ = publish(monkeypatch, tmp_path, plan, texts, 'FAIL', 'max-gap-' + source)
    assert 'lacp_max_bundle' in str(result)
    assert f'unreadable ({reason})' in result.summary
    assert 'EVIDENCE_UNAVAILABLE' in result.codes


@pytest.mark.parametrize('fixture,status', [('ios_interfaces_section_po5_lacp.txt', 'PASS'),
                                           ('ios_interfaces_section_po5_max_bundle.txt', 'FAIL')])
def test_fast_switchover_capture(monkeypatch, tmp_path, fixture, status):
    texts = captures(IOS)
    texts[f.PLATFORM_INTERFACES_READ] = raw(fixture)
    plan = planning.build_plan([task(IOS, 'lacp_interfaces', [{'name': 'Po5', 'fast_switchover': True}])],
                               HOSTVARS, preservation_enabled=False)
    assert not plan.problems
    plan.run_id, plan.observation_started_at = 'fast-switchover', 0
    assert {read.read_id for read in plan.reads} == {f.PLATFORM_INTERFACES_READ}
    publish(monkeypatch, tmp_path, plan, texts, status, 'fast-' + status)


def test_adapter_retains_controls_and_claims_only_ios_bundles():
    from ansible_collections.converg.verify.plugins.plugin_utils import adapters
    adapter = adapters.for_action('cisco.ios.ios_lacp_interfaces')
    fields = adapter.extract({'config': [{'name': 'Po5', 'max_bundle': 3, 'fast_switchover': False}]})
    assert fields['config'][0] == {'name': 'Po5', 'max_bundle': 3, 'fast_switchover': False}
    assert adapter.unclaimed_reasons(fields).leaf_reasons == {}
    intent, = adapter.to_assertions('ios-01', fields, bindings.get('lag', IOS))
    assert intent.peer == 'Port-channel5' and intent.get('max_bundle') == 3 and intent.get('fast_switchover') is False
    for platform in (IOS, EOS):
        captured = task(platform, 'lacp_interfaces', [{'name': 'Gi3' if platform == IOS else 'po6', 'max_bundle': 1, 'fast_switchover': True}])
        result = classify.classify(planning.captured_task(captured), planning.network_hosts(HOSTVARS))
        reason = 'wrong_interface_type' if platform == IOS else 'no_admission_for_leaf'
        assert result.availability_reason == reason
        if platform == EOS:
            assert 'eos' in result.reason.lower()
        coverage = classify.coverage_for(planning.captured_task(captured), result)
        assert all(entry.get('reason') == reason for entry in coverage if (entry.get('path') or '').endswith(('max_bundle', 'fast_switchover')))


@pytest.mark.parametrize('line', ['lacp max-bundle bad', 'lacp max-bundle 0', 'lacp max-bundle 9', 'lacp max-bundle',
                                 'lacp fast-switchover bad'])
def test_projection_malformed_lacp_has_fixed_parts(line):
    parsed = interface_blocks.parse_ios_blocks('interface Port-channel5\n ' + line + '\n')
    assert isinstance(parsed, c.ParseResult)
    assert line not in str(parsed.unreadable)
    assert parsed.unreadable[0].reason == 'unmodelled_kind'


def test_projection_defaults_and_typed_schema():
    for parser in (interface_blocks.parse_ios_blocks, interface_blocks.parse_eos_blocks):
        value = parser('interface Port-channel5\n no lacp max-bundle\n no lacp fast-switchover\n')
        assert value['Port-channel5']['lacp_max_bundle'] is None
        assert value['Port-channel5']['lacp_fast_switchover'] is False
    eos = interface_blocks.parse_eos_blocks('interface Port-Channel5\n lacp max-bundle 1\n lacp fast-switchover\n')
    assert eos['Port-Channel5'] == interface_blocks.empty_record()
    for field, value in [('lacp_max_bundle', True), ('lacp_max_bundle', 9), ('lacp_fast_switchover', 1)]:
        record = {**interface_blocks.empty_record(), field: value}
        with pytest.raises(ValueError, match=field):
            interface_blocks.validate_projection({'Port-channel5': record})


def test_mixed_bundle_and_member_controls_keep_bundle_claims():
    captured = task(IOS, 'lacp_interfaces', [
        {'name': 'Po5', 'max_bundle': 1, 'fast_switchover': True},
        {'name': 'Gi3', 'max_bundle': 1, 'fast_switchover': True},
    ])
    plan = planning.build_plan([captured], HOSTVARS, preservation_enabled=False)
    assert not plan.problems
    assert {claim.kind for claim in plan.obligations} == {'lag.bundle.max_bundle', 'lag.lacp.fast_switchover'}
    assert all(claim.peer == 'Port-channel5' for claim in plan.obligations)
    result = classify.classify(planning.captured_task(captured), planning.network_hosts(HOSTVARS))
    coverage = classify.coverage_for(planning.captured_task(captured), result)
    assert sum(entry.get('reason') == 'wrong_interface_type' for entry in coverage) == 2


@pytest.mark.parametrize('field,value', [('max_bundle', True), ('max_bundle', 0), ('max_bundle', 9), ('fast_switchover', 1)])
def test_bundle_adapter_rejects_wrong_control_types(field, value):
    plan = planning.build_plan([task(IOS, 'lacp_interfaces', [{'name': 'Po5', field: value}])], HOSTVARS)
    assert not plan.intents and not plan.obligations


def test_bundle_read_schema_accepts_the_static_capture():
    ios_lag.BUNDLE_MEMBERS.schema(ios_lag.BUNDLE_MEMBERS.parse(raw('ios_interfaces_po5_etherchannel_static.txt')))


@pytest.mark.parametrize('mutation', ['field', 'configured', 'bundled', 'mode', 'static_mode'])
def test_bundle_read_schema_rejects_tampered_values(mutation):
    source = 'ios_interfaces_po5_etherchannel_static.txt' if mutation == 'static_mode' else 'ios_interfaces_po5_etherchannel.txt'
    parsed = ios_lag.BUNDLE_MEMBERS.parse(raw(source))
    value = getattr(parsed, 'value', parsed)
    if mutation == 'field':
        value['secret'] = 'unclaimed'
    elif mutation == 'configured':
        value['configured'].append('GigabitEthernet99')
    elif mutation == 'bundled':
        value['members']['GigabitEthernet3']['bundled'] = 1
    elif mutation == 'mode':
        value['members']['GigabitEthernet3']['lacp_mode'] = 'on'
    else:
        # A static record carries no LACP mode; a stored one would be a fabricated source.
        value['members']['GigabitEthernet3']['lacp_mode'] = 'active'
    with pytest.raises(ValueError):
        ios_lag.BUNDLE_MEMBERS.schema(value)


def test_refused_bundle_read_blocks_round_before_decoder():
    from ansible_collections.converg.verify.plugins.plugin_utils import observing, packs
    plan = member_plan()
    texts = captures(IOS)
    commands = {read.command: texts[read.read_id] for read in plan.reads}
    commands['show interfaces Port-channel5 etherchannel'] = '% Invalid input detected at marker'
    acquired, error = observing._read_once(packs.for_platform(IOS), plan.reads, lambda command, timeout: commands[command],
                                          10, 100, lambda: 0, lambda: '2026-10-12T00:00:00Z', 0)
    assert acquired == {}
    assert 'device refused' in error
