"""Domain parser preparation preserves JSON values, parts and artifact replay."""
import json
from collections.abc import Mapping
from dataclasses import replace

import pytest
from ansible_collections.converg.verify.plugins.plugin_utils import (
    artifact,
    bindings,
    categories,
    deciding,
    obligations,
    observing,
    packs,
    planning,
    spool,
)
from ansible_collections.converg.verify.plugins.plugin_utils import contract as c
from ansible_collections.converg.verify.plugins.plugin_utils.bindings import (
    acl_fields as af,
)
from ansible_collections.converg.verify.plugins.plugin_utils.bindings import (
    eos_acl,
    ios_acl,
    lag_fields,
    ospf_fields,
    vrf_fields,
)
from ansible_collections.converg.verify.plugins.plugin_utils.bindings.ospf_fields import (
    SCHEMA_FIELDS,
)
from ansible_collections.converg.verify.plugins.plugin_utils.bindings.part_rules import REASONS
from ansible_collections.converg.verify.plugins.plugin_utils.categories import bgp
from ansible_collections.converg.verify.plugins.plugin_utils.packs.interface_blocks import EOS, IOS
from ansible_collections.converg.verify.plugins.plugin_utils.records import Obligation
from derived_gate import probe_task
from test_acl_real_captures import EOS_READS, IOS_READS, read
from test_deciding import action, decided_run, enforce_action
from test_observing import Clock
from test_seal_logic import HOSTVARS


@pytest.mark.parametrize('platform', [IOS, EOS])
def test_read_ids_and_part_rules(platform):
    assert vrf_fields.DETAIL_READ == vrf_fields.TABLE_READ == 'vrf.table'
    assert (platform, 'vrf.detail') not in REASONS
    assert (platform, 'vrf.table') in REASONS
    reads = ios_acl.PARSERS if platform == IOS else eos_acl.PARSERS
    assert len(reads) == 4
    for read_id in reads:
        assert REASONS[platform, read_id[0] if isinstance(read_id, tuple) else read_id] == af.REASONS


@pytest.mark.parametrize('platform', [IOS, EOS])
def test_lag_system_key(platform):
    domain = lag_fields.key_domain(platform)
    assert domain('system')
    assert not domain(' system') and not domain('system extra') and not domain(None)
    assert domain('GigabitEthernet3' if platform == IOS else 'Ethernet2')


@pytest.mark.parametrize('key,valid', [('process', True), ('Ethernet2', True),
    ('GigabitEthernet0/1', True), ('10.0.0.1/GigabitEthernet0/1', True),
    ('10.0.0.1/Ethernet2', True), ('system', False), ('', False), (None, False),
    ('010.0.0.1/Ethernet2', False), ('10.0.0.1/', False), ('process extra', False)])
def test_ospf_unified_key(key, valid):
    assert ospf_fields.ospf_key(key) is valid


def test_raw_word_schemas_admit_none_and_still_check_non_null_values():
    value = {'local_as': 65001, 'neighbors': {'10.100.0.2': {
        'state': 'Established', 'remote_as': 65002, 'prefixes': 2, 'raw_state': None}}}
    bgp.validate_summary(value)
    value['neighbors']['10.100.0.2']['raw_state'] = 12
    with pytest.raises(ValueError):
        bgp.validate_summary(value)
    fields = [field for fields in SCHEMA_FIELDS.values() for field in fields
              if field.name.startswith('raw_')]
    assert fields
    for field in fields:
        assert field.domain(None), field.name
        assert not field.domain({}), field.name


def assert_json_native(value):
    if isinstance(value, dict):
        assert all(type(key) is str for key in value)
        for item in value.values():
            assert_json_native(item)
    elif isinstance(value, list):
        for item in value:
            assert_json_native(item)
    else:
        assert value is None or type(value) in (bool, int, float, str), type(value)


@pytest.mark.parametrize('parser,capture', [
    (parser, capture) for reads in (IOS_READS, EOS_READS) for parser, captures in reads.items()
    if parser in (*ios_acl.PARSERS.values(), *eos_acl.PARSERS.values()) for capture in captures],
    ids=lambda v: getattr(v, '__name__', v))
def test_acl_captures_are_json_native(parser, capture):
    result = parser(read(capture))
    assert isinstance(result, c.ParseResult)
    assert not result.unreadable
    assert_json_native(result.value)
    assert json.loads(json.dumps(result.value)) == result.value


@pytest.mark.parametrize('platform', [IOS, EOS], ids=['ios', 'eos'])
def test_acl_observation_writes_and_replays_without_key_wrapper(monkeypatch, tmp_path, platform):
    cell = c.Cell((('afi', 'ipv4'),))
    read_id = af.LIST
    fields = (c.FactField('present', c.Role.CONFIG, lambda v: type(v) is bool),)

    def decode(device, values, cell, *, unreadable):
        return c.FamilyFacts(tuple(c.FactRecord(c.SubjectKey(device, cell, key), fields,
            {'present': record['present']}) for key, record in values[read_id].items()))

    def rows(item):
        return (c.Row(item.subject, 'present', c.Equals(True), c.Polarity.ASSERTED,
                      'point', 'point', 'ACL list'),)

    def domain(key):
        return isinstance(key, str) and bool(key)

    category = replace(bgp.CATEGORY, name='acl', cells=('afi',), fields=fields,
        key_domain=domain, decode=decode, rows=rows, describe=lambda cell: 'IPv4 access lists',
        kinds=(c.ClaimKind('acl.present', (read_id,), False),),
        preservation=c.PreservationSpec(c.Health('present', c.Equals(True)), None,
                                         lambda cell, count=None: 'access lists present at read'))
    parser = ios_acl.parse_ipv4_lists if platform == IOS else eos_acl.parse_ipv4_lists
    capture = 'ios_acl_ipv4_pi6.txt' if platform == IOS else 'eos_acl_ipv4_pe9.json'

    def schema(value):
        if not isinstance(value, Mapping) or not value:
            raise ValueError('ACL test read is not a nonempty mapping')
        for key, record in value.items():
            if not domain(key) or not isinstance(record, Mapping) or type(record.get('present')) is not bool:
                raise ValueError('ACL test record has an invalid key or presence field')
            assert_json_native(dict(record))

    declared = c.Read(read_id, cell, 'show ip access-lists' + (' | json' if platform == EOS else ''),
                      parser, True, key_domain=domain, schema=schema, enumerates=True)
    monkeypatch.setitem(categories.REGISTRY, 'acl', category)
    monkeypatch.setitem(bindings.REGISTRY, ('acl', platform), c.Binding('acl', platform, (declared,), (), {}))
    monkeypatch.setitem(bindings._READ_REGISTRY, (platform, read_id, declared.cell), declared)
    device = 'ios-01' if platform == IOS else 'eos-01'
    key = 'CONVERG_ACL_V4' if platform == IOS else 'default-control-plane-acl'
    item = Obligation('0000000000000001', device, 'acl.present', key, cell=cell, category='acl')
    item = replace(item, rows=rows(item))
    monkeypatch.setattr(obligations, 'derive', lambda intents: [item])
    plan = planning.build_plan([probe_task(monkeypatch, device, platform)], HOSTVARS,
        sampling_policy=planning.SamplingPolicy(initial_delay=0), preservation_enabled=False)
    plan.run_id, plan.observation_started_at = 'acl-json-test', 0
    assert not plan.problems
    clock = Clock()
    observed, _ = observing.observe_device(device, packs.for_platform(platform),
        [o.to_dict() for o in plan.obligations], lambda *args: read(capture), reads=plan.reads,
        policy=plan.sampling_policy, started_at=0, now=clock.now, sleep=clock.sleep,
        utcnow=lambda: '2026-10-07T00:00:00Z')
    sealed = {**plan.to_dict(), 'digest': plan.digest()}
    fragment = {'device': device, 'plan_digest': plan.digest(),
                'observations': [o.to_dict() for o in observed]}
    decision = deciding.reconcile(sealed, [fragment])
    assert decision.status == 'PASS', decision.summary
    body, _ = deciding.build_body_and_counts(sealed, [fragment])
    written = artifact.write(tmp_path, 'acl-json', decision, body, {})
    assert written.path.is_file()
    assert artifact.recomputed_result(decision, body)['status'] == 'PASS'
    spool.close_run()
    try:
        decided_run(tmp_path, monkeypatch, sealed, [fragment])
        assert action(enforce_action, monkeypatch).run()['converg_status'] == 'PASS'
    finally:
        spool.close_run()
