"""Registered LAG claims on device captures, including sealed publication and replay."""
import json
import os
from dataclasses import replace
from pathlib import Path

import pytest
from ansible_collections.converg.verify.plugins.plugin_utils import (
    adapters,
    artifact,
    bindings,
    classify,
    deciding,
    obligations,
    packs,
    planning,
    spool,
)
from ansible_collections.converg.verify.plugins.plugin_utils import contract as c
from ansible_collections.converg.verify.plugins.plugin_utils.bindings import eos_lag, ios_lag
from ansible_collections.converg.verify.plugins.plugin_utils.bindings import lag_fields as f
from ansible_collections.converg.verify.plugins.plugin_utils.categories import lag
from ansible_collections.converg.verify.plugins.plugin_utils.records import (
    Acquisition,
    Obligation,
    Observation,
)
from read_fixtures import timing
from test_deciding import action, decided_run, enforce_action
from test_seal_logic import HOSTVARS, bgp_task

FIXTURES = Path(__file__).parent / 'fixtures'
IOS, EOS = f.IOS, f.EOS


@pytest.fixture(autouse=True)
def clean_spool():
    spool.close_run()
    spool.clear_capture_failure()
    yield
    spool.close_run()
    spool.clear_capture_failure()


def raw(name):
    return (FIXTURES / name).read_text()


def captures(platform, summary=None, internal=None, peer=None):
    ios = platform == IOS
    return {
        **({f.BUNDLE_MEMBERS_READ: raw('ios_interfaces_po5_etherchannel.txt')} if ios else {}),
        f.SUMMARY_READ: raw(summary or ('ios_etherchannel_summary_bndl_susp.txt' if ios else 'eos_port_channel_detailed_rejoin.json')),
        f.LACP_INTERNAL_READ: raw(internal or ('ios_lacp_internal_detail.txt' if ios else 'eos_lacp_interface_detailed_rejoin.json')),
        f.LACP_NEIGHBOR_READ: raw(peer or ('ios_lacp_neighbor_detail.txt' if ios else 'eos_lacp_peer_detailed.json')),
        f.PLATFORM_INTERFACES_READ: (raw('lag_registered/ios_proto_gi3.txt') + raw('lag_registered/ios_proto_gi4.txt')
                                     if ios else raw('lag_registered/eos_proto_config.txt')),
        f.SYS_ID_READ: raw('ios_lacp_sys_id_default.txt' if ios else 'eos_lacp_sys_id_detailed.json'),
        f.COUNTERS_READ: raw('ios_lacp_counters.txt' if ios else 'eos_lacp_counters.json'),
    }


def item(platform, kind, key, expected):
    device = 'ios-01' if platform == IOS else 'eos-01'
    found = Obligation('0000000000000001', device, 'lag.' + kind, key, expected, cell=lag.CELL, category='lag')
    return replace(found, rows=lag.rows_for(found))


def task(platform, resource, config, state='merged'):
    vendor = 'ios' if platform == IOS else 'eos'
    name = f'{"cisco.ios" if platform == IOS else "arista.eos"}.{vendor}_{resource}'
    base = bgp_task(1, vendor + '-01', '10.100.0.2', '65002', '65001')
    base.update(action=name, fields=adapters.for_action(name).extract({'state': state, 'config': config}))
    return base


def plan_for(monkeypatch, platform, claims, preservation=False, *, member_config=None):
    monkeypatch.setattr(obligations, 'derive', lambda intents: claims)
    captured = [task(platform, 'lacp', {'system': {'priority': 4096}})]
    if platform == IOS:
        peers = sorted({claim.peer for claim in claims if claim.kind in {'lag.member.mode', 'lag.member.bundled'}})
        if peers:
            captured = [task(platform, 'lag_interfaces', [{'name': 'Port-channel5', 'members': [
                {'member': peer, 'mode': 'active'} for peer in peers]}])]
    if member_config is not None:
        captured = [task(platform, 'lag_interfaces', member_config)]
    # These tests supply individual observation obligations directly. Keep that
    # fixture distinct from a resource task whose obligations come from its input.
    for record in captured:
        fixture_action = 'test.observations.' + record['action'].split('.')[-1]
        monkeypatch.setitem(adapters._ADAPTERS, fixture_action, adapters.for_action(record['action']))
        record['action'] = fixture_action
    plan = planning.build_plan(captured, HOSTVARS, preservation_enabled=preservation)
    plan.run_id, plan.observation_started_at = 'lag-captures', 0
    plan.preservation['started_monotonic'] = 0
    assert not plan.problems, plan.problems
    return plan


def publish(monkeypatch, tmp_path, plan, texts, status, case, *, later_texts=None, records=()):
    observations = []
    for offset, read in enumerate(plan.reads):
        declaration = bindings.read_for(read.platform, read.read_id, read.cell)
        pack = packs.for_platform(read.platform)
        def text(number, read=read):
            source = later_texts if number and later_texts is not None else texts
            return source.get(read.command, source[read.read_id])
        rounds = tuple(Acquisition(number, declaration.parse(text(number)),
                       timing(20 + number * 10 + offset * .2, 20.1 + number * 10 + offset * .2)) for number in range(3))
        observations.append(Observation(read.read, read.device, pack.name, pack.version, rounds).to_dict())
    sealed = {**plan.to_dict(), 'digest': plan.digest()}
    fragments = [{'device': plan.devices[0], 'plan_digest': plan.digest(), 'observations': observations}]
    result = deciding.reconcile(sealed, fragments)
    assert result.status == status, (result.summary, result.problems)
    body, _ = deciding.build_body_and_counts(sealed, fragments)
    written = artifact.write(tmp_path / 'published', plan.run_id, result, body, {})
    assert written.path.is_file()
    assert artifact.recomputed_result(result, body)['status'] == status
    run = decided_run(tmp_path, monkeypatch, sealed, fragments, records=records)
    assert action(enforce_action, monkeypatch, args={'mode': 'audit'}).run()['converg_status'] == status
    if status == 'PASS':
        assert action(enforce_action, monkeypatch).run()['converg_status'] == 'PASS'
    if os.environ.get('LAG_ACCEPTANCE_OUT'):
        target = Path(os.environ['LAG_ACCEPTANCE_OUT'])
        target.mkdir(parents=True, exist_ok=True)
        (target / (case + '.json')).write_text(written.path.read_text())
    assert spool.read_document(run, 'verdict')['status'] == status
    return result, body


@pytest.mark.parametrize('platform,member,bundle,status,preservation', [
    (IOS, 'GigabitEthernet3', 'Port-channel5', 'PASS', False),
    (IOS, 'GigabitEthernet4', 'Port-channel5', 'FAIL', False),
    (IOS, 'GigabitEthernet3', 'Port-channel9', 'FAIL', False),
    (IOS, 'GigabitEthernet3', 'Port-channel5', 'PASS', True),
    (EOS, 'Ethernet2', 'Port-Channel6', 'PASS', False),
    (EOS, 'Ethernet3', 'Port-Channel6', 'FAIL', False),
    (EOS, 'Ethernet2', 'Port-Channel6', 'PASS', True),
])
def test_seven_prototype_cases(monkeypatch, tmp_path, platform, member, bundle, status, preservation):
    claims = [item(platform, 'member.present', member, {'bundle': bundle}),
              replace(item(platform, 'member.bundled', member, {'mode': 'active'}), obligation_id='0000000000000002')]
    plan = plan_for(monkeypatch, platform, claims, preservation)
    result, _ = publish(monkeypatch, tmp_path, plan, captures(platform), status,
                         f'prototype-{member}-{bundle}-{preservation}')
    if preservation:
        expected = ({'GigabitEthernet3': 'HEALTHY_AT_READ', 'GigabitEthernet4': 'UNKNOWN'} if platform == IOS
                    else {'Ethernet2': 'HEALTHY_AT_READ', 'Ethernet3': 'UNKNOWN'})
        assert {finding['peer']: finding['status'] for finding in result.preservation['findings']} == expected
        assert 'PROVEN_INTERVAL' not in str(result.preservation)
        if platform == EOS:
            finding = next(finding for finding in result.preservation['findings'] if finding['peer'] == member)
            assert finding['status'] == 'HEALTHY_AT_READ'
            assert set(finding['evidence']['age']) == {
                'seconds', 'semantics', 'granularity_seconds', 'certified', 'basis', 'transition_epoch'}
            assert finding['evidence']['age']['basis'] == 'eos_epoch_without_clock'
            assert finding['evidence']['age']['certified'] is False
            assert 'EOS clock basis is uncertified' in finding['detail']


@pytest.mark.parametrize('platform,status,observed', [(IOS, 'FAIL', 'active'), (EOS, 'PASS', 'passive')])
def test_mode_change_capture(monkeypatch, tmp_path, platform, status, observed):
    vendor, member = ('ios', 'GigabitEthernet4') if platform == IOS else ('eos', 'Ethernet3')
    plan = plan_for(monkeypatch, platform, [item(platform, 'member.mode', member, {'mode': 'passive'})])
    texts = captures(platform)
    for index, read_id in enumerate((f.SUMMARY_READ, f.LACP_INTERNAL_READ, f.LACP_NEIGHBOR_READ, f.SYS_ID_READ, f.COUNTERS_READ), 1):
        texts[read_id] = raw(f'lag_registered/{vendor}_mode_{index}.txt')
    texts[f.PLATFORM_INTERFACES_READ] = raw(f'lag_registered/{vendor}_mode_config.txt')
    values = {rid: bindings.read_for(platform, rid, lag.CELL).parse(value) for rid, value in texts.items()}
    facts = lag.decode(vendor + '-01', values, unreadable={})
    assert facts.get(c.SubjectKey(vendor + '-01', lag.CELL, member)).values['mode'] == observed
    module = json.loads(raw(f'lag_registered/{vendor}_mode_result.json'))
    assert module['changed'] is True
    assert any('mode passive' in command for command in module['commands'])
    result, body = publish(monkeypatch, tmp_path, plan, texts, status, vendor + '-mode-drift')
    if platform == IOS:
        assert 'STATE_MISMATCH' in result.codes
        assert 'active' in str(body['observations'])


@pytest.mark.parametrize('platform,member,summary,internal,peer,status', [
    (IOS, 'GigabitEthernet3', None, None, 'ios_lacp_neighbor_detail.txt', 'PASS'),
    (IOS, 'GigabitEthernet4', 'ios_etherchannel_summary_expired_susp.txt', None, 'ios_lacp_neighbor_detail_partner_cleared.txt', 'FAIL'),
    (EOS, 'Ethernet2', 'eos_port_channel_detailed_silent.json', 'eos_lacp_interface_detailed_silent.json', 'eos_lacp_peer_detailed_silent.json', 'PASS'),
    (EOS, 'Ethernet3', 'eos_port_channel_detailed_expired.json', 'eos_lacp_interface_detailed_empty.json', 'eos_lacp_peer_detailed_expired.json', 'FAIL'),
])
def test_partner_captures(monkeypatch, tmp_path, platform, member, summary, internal, peer, status):
    plan = plan_for(monkeypatch, platform, [item(platform, 'partner.in_sync', member, {})])
    texts = captures(platform, summary, internal, peer)
    # Partner rows do not use mode; configuration is still consumed for member health.
    texts[f.PLATFORM_INTERFACES_READ] = ''
    result, _ = publish(monkeypatch, tmp_path, plan, texts, status, 'partner-' + peer)
    if status == 'FAIL':
        assert 'EVIDENCE_UNAVAILABLE' in result.codes
        assert 'condition_unmet' in str(result)


@pytest.mark.parametrize('platform,member', [(IOS, 'GigabitEthernet3'), (EOS, 'Ethernet3')])
def test_static_capture(monkeypatch, tmp_path, platform, member):
    vendor = 'ios' if platform == IOS else 'eos'
    texts = captures(platform)
    texts[f.SUMMARY_READ] = raw(f'lag_registered/{vendor}_static_1.txt')
    texts[f.LACP_INTERNAL_READ] = raw(f'lag_registered/{vendor}_static_2.txt')
    texts[f.PLATFORM_INTERFACES_READ] = raw('lag_registered/ios_static_0.txt') if platform == IOS else ''
    name = 'Po5' if platform == IOS else 'Po6'
    captured = task(platform, 'lag_interfaces', [{'name': name, 'members': [{'member': member, 'mode': 'on'}]}])
    plan = planning.build_plan([captured], HOSTVARS, preservation_enabled=False)
    assert not plan.problems
    plan.run_id, plan.observation_started_at = 'lag-captures', 0
    if platform == IOS:
        # Same lg4x round: the static bundle read lists Gi3 bundled and prints no LACP mode.
        texts[f.BUNDLE_MEMBERS_READ] = raw('ios_interfaces_po5_etherchannel_static.txt')
    if platform == EOS:
        # This round captured the static mode but lacks the configured bundle read.
        result, _ = publish(monkeypatch, tmp_path, plan, texts, 'FAIL', 'eos-static-missing-config', records=[captured])
        assert 'configured_bundle' in result.summary and 'EVIDENCE_UNAVAILABLE' in result.codes
        texts[f.PLATFORM_INTERFACES_READ] = ''
        isolated = plan_for(monkeypatch, platform, [item(platform, 'member.mode', member, {'mode': 'on'})])
        publish(monkeypatch, tmp_path / 'mode', isolated, texts, 'PASS', 'eos-static')
    else:
        publish(monkeypatch, tmp_path, plan, texts, 'PASS', vendor + '-static', records=[captured])


def test_passive_capture(monkeypatch, tmp_path):
    texts = captures(EOS, 'eos_port_channel_detailed_passive.json', 'eos_lacp_interface_detailed_empty.json')
    texts[f.PLATFORM_INTERFACES_READ] = raw('lag_registered/eos_passive_config.txt')
    plan = plan_for(monkeypatch, EOS, [item(EOS, 'member.mode', 'Ethernet3', {'mode': 'passive'})])
    publish(monkeypatch, tmp_path, plan, texts, 'PASS', 'eos-passive')


@pytest.mark.parametrize('platform', [IOS, EOS])
@pytest.mark.parametrize('source', ['admin_down', 'channel_group'])
def test_consumed_parts_never_pass(monkeypatch, tmp_path, platform, source):
    member = 'GigabitEthernet3' if platform == IOS else 'Ethernet2'
    bundle = 'Port-channel5' if platform == IOS else 'Port-Channel6'
    texts = captures(platform)
    # SYNTHETIC: malformed claimed line, beside otherwise passing real observations.
    texts[f.PLATFORM_INTERFACES_READ] = f'interface {member}\n ' + (
        'shutdown unreadable\n' if source == 'admin_down' else 'channel-group invalid\n')
    kind, expected = ('member.bundled', {'mode': 'active'}) if source == 'admin_down' else ('member.present', {'bundle': bundle})
    plan = plan_for(monkeypatch, platform, [item(platform, kind, member, expected)], True)
    result, _ = publish(monkeypatch, tmp_path, plan, texts, 'FAIL', f'parts-{platform}-{source}')
    assert 'EVIDENCE_UNAVAILABLE' in result.codes
    assert 'unmodelled_kind' in str(result)
    assert 'unreadable (unmodelled_kind)' in str(result)
    other = 'GigabitEthernet4' if platform == IOS else 'Ethernet3'
    expected = {member: 'UNKNOWN' if source == 'admin_down' else 'HEALTHY_AT_READ', other: 'UNKNOWN'}
    assert {finding['peer']: finding['status'] for finding in result.preservation['findings']} == expected
    parsed = bindings.read_for(platform, f.PLATFORM_INTERFACES_READ, lag.CELL).parse(texts[f.PLATFORM_INTERFACES_READ])
    family = lag.decode(plan.devices[0], {f.SUMMARY_READ: bindings.read_for(platform, f.SUMMARY_READ, lag.CELL).parse(texts[f.SUMMARY_READ]),
                       f.PLATFORM_INTERFACES_READ: parsed.value}, unreadable={f.PLATFORM_INTERFACES_READ: parsed.unreadable})
    fact = family.get(c.SubjectKey(plan.devices[0], lag.CELL, member))
    if source == 'admin_down':
        assert lag.CATEGORY.preservation.health.unreadable_fields(fact) == ['admin_down']
        assert not lag.CATEGORY.preservation.health.holds(fact)
        finding = next(finding for finding in result.preservation['findings'] if finding['peer'] == member)
        assert finding['detail'] == 'Health field unreadable: admin_down (unmodelled_kind); preservation is unknown.'


@pytest.mark.parametrize('platform', [IOS, EOS])
@pytest.mark.parametrize('state', ['merged', 'replaced'])
@pytest.mark.parametrize('resource', ['lag_interfaces', 'lacp', 'lacp_interfaces'])
def test_six_adapters(platform, state, resource):
    bundle, member = ('Po5', 'Gi3') if platform == IOS else ('po6', 'ethernet2')
    configs = {'lag_interfaces': [{'name': bundle, 'members': [{'member': member, 'mode': 'active'}]}],
               'lacp': {'system': {'priority': 4096}}, 'lacp_interfaces': [{'name': member, 'port_priority': 123}]}
    plan = planning.build_plan([task(platform, resource, configs[resource], state)], HOSTVARS, preservation_enabled=False)
    assert not plan.problems
    assert plan.intents and plan.obligations
    if resource == 'lag_interfaces':
        assert any(claim.kind == 'lag.bundle.members' for claim in plan.obligations) == (state == 'replaced')


def test_partial_member_withholding_has_no_assertion_or_row():
    config = [{'name': 'Port-Channel6', 'members': [{'member': 'Ethernet2', 'mode': 'active'}, {'member': 'Ethernet3'}]}]
    captured = task(EOS, 'lag_interfaces', config, 'replaced')
    plan = planning.build_plan([captured], HOSTVARS, preservation_enabled=False)
    assert not plan.problems and plan.intents
    assert all(intent.peer != 'Ethernet3' for intent in plan.intents)
    assert all(claim.peer != 'Ethernet3' and claim.kind != 'lag.bundle.members' for claim in plan.obligations)
    result = classify.classify(planning.captured_task(captured), planning.network_hosts(HOSTVARS))
    coverage = classify.coverage_for(planning.captured_task(captured), result)
    assert any(entry.get('reason') == 'mode_required' for entry in coverage)


@pytest.mark.parametrize('leaf', ['link', 'max_bundle', 'fast_switchover'])
def test_partial_leaf_withholding_has_no_assertion_or_row(leaf):
    resource = 'lag_interfaces' if leaf == 'link' else 'lacp_interfaces'
    config = ([{'name': 'Port-channel5', 'members': [{'member': 'Gi3', 'mode': 'active', 'link': 1}]}]
              if leaf == 'link' else [{'name': 'Gi3', 'port_priority': 123, leaf: True if leaf == 'fast_switchover' else 1}])
    captured = task(IOS, resource, config)
    adapter = adapters.for_action(captured['action'])
    direct = adapter.to_assertions('ios-01', captured['fields'], bindings.get('lag', IOS))
    assert all(assertion.attribute != leaf for intent in direct for assertion in intent.assertions)
    plan = planning.build_plan([captured], HOSTVARS, preservation_enabled=False)
    assert not plan.problems and plan.intents
    assert all(assertion.attribute != leaf for intent in plan.intents for assertion in intent.assertions)
    assert all(row.field != leaf for claim in plan.obligations for row in claim.rows)
    adapter = adapters.for_action(captured['action'])
    expected = 'no_reader_for_leaf' if leaf == 'link' else 'wrong_interface_type'
    assert expected in adapter.unclaimed_reasons(captured['fields']).leaf_reasons.values()


@pytest.mark.parametrize('platform', [IOS, EOS])
def test_system_priority_read(monkeypatch, tmp_path, platform):
    texts = captures(platform)
    module = ios_lag if platform == IOS else eos_lag
    expected = module.parse_sys_id(texts[f.SYS_ID_READ])['system_priority']
    captured = task(platform, 'lacp', {'system': {'priority': expected}})
    plan = planning.build_plan([captured], HOSTVARS, preservation_enabled=False)
    assert not plan.problems
    plan.run_id, plan.observation_started_at = 'lag-captures', 0
    publish(monkeypatch, tmp_path, plan, texts, 'PASS', platform + '-system', records=[captured])


@pytest.mark.parametrize('platform', [IOS, EOS])
def test_read_schemas_all_captures(platform):
    module = ios_lag if platform == IOS else eos_lag
    for read in module.READS:
        for capture in module.CERTIFIED[read.read_id]:
            value = read.parse(raw(capture))
            read.schema(value.value if isinstance(value, c.ParseResult) else value)
            assert json.loads(json.dumps(value.value if isinstance(value, c.ParseResult) else value)) == value


def test_pagp_task_reason_and_no_assertions():
    captured = task(IOS, 'lag_interfaces', [{'name': 'Po5', 'members': [{'member': 'Gi3', 'mode': 'desirable'}]}])
    result = classify.classify(planning.captured_task(captured), planning.network_hosts(HOSTVARS))
    assert result.availability_reason == 'no_reader_for_mode'
    assert not planning.build_plan([captured], HOSTVARS).intents


def test_replaced_members_follow_intent(monkeypatch, tmp_path):
    captured = task(EOS, 'lag_interfaces', [{'name': 'Port-Channel6', 'members': [{'member': 'Ethernet2', 'mode': 'active'}]}], 'replaced')
    plan = planning.build_plan([captured], HOSTVARS, preservation_enabled=False)
    assert not plan.problems
    members = next(claim for claim in plan.obligations if claim.kind == 'lag.bundle.members')
    assert list(members.expected['members']) == ['Ethernet2']
    plan = plan_for(monkeypatch, EOS, [members])
    texts = captures(EOS, 'eos_port_channel_detailed_no_members.json')
    publish(monkeypatch, tmp_path, plan, texts, 'FAIL', 'eos-replaced-defect')


@pytest.mark.parametrize('platform', [IOS, EOS])
def test_lag_configuration_secrets_through_observe(monkeypatch, tmp_path, capsys, platform):
    from time import monotonic
    from types import SimpleNamespace

    from ansible_collections.converg.verify.plugins.action import decide as decide_action
    from ansible_collections.converg.verify.plugins.action import observe as observe_action
    from ansible_collections.converg.verify.plugins.plugin_utils import observing
    from support.ledger import anchor_run
    from test_configuration_projection import planted_fixture

    member, planted, tokens = planted_fixture(platform)
    texts = captures(platform)
    if platform == IOS:
        planted += 'interface Port-channel5\n lacp max-bundle 1\n lacp fast-switchover\n unknown ' + tokens[-1] + '\n'
    texts[f.PLATFORM_INTERFACES_READ] = planted
    plan = plan_for(monkeypatch, platform, [item(platform, 'member.mode', member, {'mode': 'active'})])
    plan.sampling_policy = planning.SamplingPolicy(initial_delay=0)
    run = spool.open_run(base_dir=tmp_path / 'spool')
    spool.seal_run(run)
    plan.run_id, plan.observation_started_at = run.token, monotonic()
    sealed = {**plan.to_dict(), 'digest': plan.digest()}
    spool.write_document(run, 'plan', sealed)
    anchor_run(run)
    by_command = {read.command: texts[read.read_id] for read in plan.reads}

    class FixtureConnection:
        def __init__(self, socket_path):
            assert socket_path == 'fixture-socket'

        def get(self, *, command):
            return by_command[command]

    monkeypatch.setattr(observe_action, 'Connection', FixtureConnection)
    observer = action(observe_action, monkeypatch)
    observer._task.delegate_to = plan.devices[0]
    observer._connection = SimpleNamespace(socket_path='fixture-socket')
    observed = observer.run()
    anchor_run(run)
    fragment = spool.read_anchored(run, observing.observation_document_name(plan.devices[0]))
    if platform == IOS:
        projected = next(observation for observation in fragment['observations']
                         if observation['read'] == next(read.read for read in plan.reads if read.read_id == f.PLATFORM_INTERFACES_READ))
        assert projected['rounds'][0]['value']['Port-channel5']['lacp_max_bundle'] == 1
        assert projected['rounds'][0]['value']['Port-channel5']['lacp_fast_switchover'] is True
    for token in tokens:
        assert token not in json.dumps(fragment), 'planted secret escaped the LAG configuration read'
    result = deciding.reconcile(sealed, [fragment])
    assert result.status == 'PASS', result.summary
    published = action(decide_action, monkeypatch).run()
    anchor_run(run)
    enforced = action(enforce_action, monkeypatch).run()
    assert enforced['converg_status'] == 'PASS'
    captured = capsys.readouterr()
    surfaces = [json.dumps(sealed).encode(), json.dumps(fragment).encode(),
                str((result, observed, published, enforced, captured)).encode(),
                *(path.read_bytes() for path in tmp_path.rglob('*') if path.is_file())]
    for token in tokens:
        assert all(token.encode() not in surface for surface in surfaces)


@pytest.mark.parametrize('platform,field,expected', [
    (IOS, 'actor_port_priority', 32768), (EOS, 'actor_port_priority', 32768),
    (IOS, 'rate', 'slow'), (EOS, 'rate', 'slow'),
])
def test_port_priority_and_rate(monkeypatch, tmp_path, platform, field, expected):
    key = 'GigabitEthernet3' if platform == IOS else 'Ethernet2'
    if platform == IOS and field == 'rate':
        # IOS supplies rate observations but its resource adapter has no timer input.
        plan = plan_for(monkeypatch, platform, [item(platform, 'lacp.rate', key, {field: expected})])
        publish(monkeypatch, tmp_path, plan, captures(platform), 'PASS', platform + '-' + field)
        return
    leaf = 'port_priority' if field == 'actor_port_priority' else 'timer'
    captured = task(platform, 'lacp_interfaces', [{'name': key, leaf: expected}])
    plan = planning.build_plan([captured], HOSTVARS, preservation_enabled=False)
    assert not plan.problems
    plan.run_id, plan.observation_started_at = 'lag-captures', 0
    publish(monkeypatch, tmp_path, plan, captures(platform), 'PASS', platform + '-' + field, records=[captured])


def test_bundle_derived_fields_and_consistency(monkeypatch, tmp_path):
    texts = captures(IOS)
    for index, read_id in enumerate((f.SUMMARY_READ, f.LACP_INTERNAL_READ, f.LACP_NEIGHBOR_READ), 1):
        texts[read_id] = raw(f'lag_registered/ios_mode_{index}.txt')
    texts[f.PLATFORM_INTERFACES_READ] = ''
    plan = plan_for(monkeypatch, IOS, [item(IOS, 'partner.consistent', 'Port-channel5', {})])
    publish(monkeypatch, tmp_path, plan, texts, 'PASS', 'ios-consistent')
    values = {rid: bindings.read_for(IOS, rid, lag.CELL).parse(value) for rid, value in texts.items()}
    family = lag.decode('ios-01', values, unreadable={})
    bundle = family.get(c.SubjectKey('ios-01', lag.CELL, 'Port-channel5'))
    assert bundle.values['active_count'] == 2
    assert bundle.values['standby_count'] == 0
    assert bundle.values['partner_consistent'] is True
    # SYNTHETIC: a changed key on one partner refutes consistency.
    values[f.LACP_NEIGHBOR_READ]['GigabitEthernet4']['partner_oper_key'] = 999
    bundle = lag.decode('ios-01', values, unreadable={}).get(bundle.subject)
    assert bundle.values['partner_consistent'] is False
    gap = c.Unreadable('GigabitEthernet4', frozenset({'partner_oper_key'}), 'unknown_word', 'fixed', 'capture')
    bundle = lag.decode('ios-01', values, unreadable={f.LACP_NEIGHBOR_READ: (gap,)}).get(bundle.subject)
    assert 'partner_consistent' in bundle.unreadable


@pytest.mark.parametrize('key', ['Gi3', 'Et2', 'po5', 'ethernet2', 'bad name', '', None])
def test_category_key_refuses_noncanonical_names(key):
    assert not lag.key_domain(key)


@pytest.mark.parametrize('state', ['deleted', 'overridden', 'rendered', 'parsed', 'gathered'])
def test_unsupported_states_are_named(state):
    captured = task(IOS, 'lag_interfaces', [{'name': 'Po5', 'members': [{'member': 'Gi3', 'mode': 'active'}]}], state)
    result = classify.classify(planning.captured_task(captured), planning.network_hosts(HOSTVARS))
    assert result.availability_reason in {'unsupported_state', 'no_change_state'}
    assert not planning.build_plan([captured], HOSTVARS).intents


def test_ios_default_mode_and_eos_missing_mode():
    config = [{'name': 'Po5', 'members': [{'member': 'Gi3'}]}]
    plan = planning.build_plan([task(IOS, 'lag_interfaces', config)], HOSTVARS)
    assert next(claim for claim in plan.obligations if claim.kind == 'lag.member.mode').expected['mode'] == 'on'
    assert not any(claim.kind.startswith('lag.partner') for claim in plan.obligations)
    captured = task(EOS, 'lag_interfaces', [{'name': 'po6', 'members': [{'member': 'Et2'}]}])
    result = classify.classify(planning.captured_task(captured), planning.network_hosts(HOSTVARS))
    assert result.availability_reason == 'mode_required'


def test_two_lacp_members_derive_consistency():
    captured = task(IOS, 'lag_interfaces', [{'name': 'Po5', 'members': [
        {'member': 'Gi3', 'mode': 'active'}, {'member': 'Gi4', 'mode': 'passive'}]}])
    plan = planning.build_plan([captured], HOSTVARS)
    assert not plan.problems
    assert any(claim.kind == 'lag.partner.consistent' for claim in plan.obligations)


def test_imported_capture_hashes():
    import hashlib
    manifest = json.loads(raw('lag_registered/provenance.json'))
    assert len(manifest) == 24
    for entry in manifest:
        data = (FIXTURES / 'lag_registered' / entry['file']).read_bytes()
        assert hashlib.sha256(data).hexdigest() == entry['sha256']


@pytest.mark.parametrize('platform,printed,key', [(IOS, 'Gi3', 'GigabitEthernet3'), (EOS, 'Et2', 'Ethernet2')])
def test_shared_interface_aliases_and_parts(monkeypatch, tmp_path, platform, printed, key):
    texts = captures(platform)
    texts[f.PLATFORM_INTERFACES_READ] = texts[f.PLATFORM_INTERFACES_READ].replace('interface ' + key, 'interface ' + printed)
    bundle = 'Port-channel5' if platform == IOS else 'Port-Channel6'
    plan = plan_for(monkeypatch, platform, [item(platform, 'member.present', key, {'bundle': bundle})])
    publish(monkeypatch, tmp_path, plan, texts, 'PASS', platform + '-shared-alias')
    # SYNTHETIC: the part retains the printed alias and must reach the canonical fact.
    texts[f.PLATFORM_INTERFACES_READ] = f'interface {printed}\n shutdown malformed\n'
    projection = bindings.read_for(platform, f.PLATFORM_INTERFACES_READ, lag.CELL).parse(texts[f.PLATFORM_INTERFACES_READ])
    summary = bindings.read_for(platform, f.SUMMARY_READ, lag.CELL).parse(texts[f.SUMMARY_READ])
    facts = lag.decode(plan.devices[0], {f.SUMMARY_READ: summary, f.PLATFORM_INTERFACES_READ: projection.value},
                       unreadable={f.PLATFORM_INTERFACES_READ: projection.unreadable})
    assert 'admin_down' in facts.get(c.SubjectKey(plan.devices[0], lag.CELL, key)).unreadable


def test_ios_timer_is_not_claimed_or_asserted():
    adapter = adapters.for_action('cisco.ios.ios_lacp_interfaces')
    assert 'config[].timer' not in adapter.claimed_fields
    fields = adapter.extract({'config': [{'name': 'Gi3', 'port_priority': 100, 'timer': 'fast'}]})
    assertions = adapter.to_assertions('ios-01', fields, bindings.get('lag', IOS))
    assert assertions and all(item.get('rate') is None for item in assertions)
    rows = [row for obligation in lag.omega(assertions) for row in obligation.rows]
    assert rows and all(row.field != 'rate' for row in rows)


@pytest.mark.parametrize('platform', [IOS, EOS])
def test_absent_summary_member_refutes_with_lacp_record(monkeypatch, tmp_path, platform):
    member, bundle, summary = (
        ('GigabitEthernet3', 'Port-channel5', 'ios_etherchannel_summary_empty_group.txt') if platform == IOS else
        ('Ethernet2', 'Port-Channel6', 'eos_port_channel_detailed_no_members.json'))
    claims = [item(platform, 'member.present', member, {'bundle': bundle}),
              replace(item(platform, 'member.mode', member, {'mode': 'active'}), obligation_id='0000000000000002')]
    # SYNTHETIC combination of real captures: LACP still lists the interface,
    # while the enumerating summary proves that it belongs to no bundle.
    plan = plan_for(monkeypatch, platform, claims)
    result, _ = publish(monkeypatch, tmp_path, plan, captures(platform, summary), 'FAIL', platform + '-absent-summary-member')
    assert 'STATE_MISMATCH' in result.codes
