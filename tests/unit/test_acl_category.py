"""Registered ACL claims through planning, publication and replay."""
import json
from pathlib import Path

import pytest
from ansible_collections.converg.verify.plugins.plugin_utils import (
    adapters,
    artifact,
    bindings,
    planning,
    spool,
)
from ansible_collections.converg.verify.plugins.plugin_utils import contract as c
from ansible_collections.converg.verify.plugins.plugin_utils.bindings import acl_fields as f
from ansible_collections.converg.verify.plugins.plugin_utils.bindings import eos_acl, ios_acl
from ansible_collections.converg.verify.plugins.plugin_utils.categories import acl
from ansible_collections.converg.verify.plugins.plugin_utils.records import Acquisition, Observation
from read_fixtures import timing
from test_seal_logic import HOSTVARS
from test_structured_expected import publish

FIXTURES = Path(__file__).parent / 'fixtures'
IOS, EOS = 'cisco.ios.ios', 'arista.eos.eos'


@pytest.fixture(autouse=True)
def clean_spool():
    spool.close_run()
    spool.clear_capture_failure()
    yield
    spool.close_run()
    spool.clear_capture_failure()


def task(platform, aces, *, name='CONVERG_ACL_V4', state='merged', afi='ipv4', extra=None):
    vendor = 'ios' if platform == IOS else 'eos'
    action = f'{"cisco" if vendor == "ios" else "arista"}.{vendor}.{vendor}_acls'
    definition = {'name': name, 'aces': aces, **(extra or {})}
    if platform == IOS and afi == 'ipv4':
        definition['acl_type'] = 'extended'
    args = {'state': state, 'config': [{'afi': afi, 'acls': [definition]}]}
    adapter = adapters.for_action(action)
    fields = adapter.extract(args)
    return {'sequence': 1, 'host': f'{vendor}-01', 'action': action, 'args_available': True,
            'arg_keys': sorted(args), 'fields': fields}


def plan_for(task_value):
    plan = planning.build_plan([task_value], HOSTVARS, preservation_enabled=False,
                              sampling_policy=planning.SamplingPolicy(initial_delay=0))
    assert not plan.problems, plan.problems
    assert plan.obligations
    plan.run_id, plan.observation_started_at = 'acl-test', 0
    return plan


def retained(plan, captures):
    observations = []
    for number, planned in enumerate(plan.reads):
        read = bindings.read_for(planned.platform, planned.read_id, planned.cell)
        raw = captures[planned.read_id]
        parsed = read.parse(raw)
        pack = 'converg.verify.ios' if planned.platform == IOS else 'converg.verify.eos'
        from ansible_collections.converg.verify.plugins.plugin_utils import packs
        observations.append(Observation(planned.read, planned.device, pack, packs.get(planned.platform).version,
            (Acquisition(0, parsed, timing(20 + number, 20.1 + number)),)))
    # The production boundary writes and reads the sealed plan as JSON before decide.
    sealed = json.loads(json.dumps({**plan.to_dict(), 'digest': plan.digest()}))
    return sealed, [{'device': plan.reads[0].device, 'plan_digest': plan.digest(),
                     'observations': [observation.to_dict() for observation in observations]}]


def permit(seq=None):
    return {'grant': 'permit', 'protocol': 'tcp', 'source': {'host': '192.0.2.1'},
            'destination': {'any': True}, **({'sequence': seq} if seq else {})}


def deny(seq=None):
    return {'grant': 'deny', 'protocol': 'ip',
            'source': {'address': '198.51.100.0', 'wildcard_bits': '0.0.0.255'},
            'destination': {'any': True}, **({'sequence': seq} if seq else {})}


@pytest.mark.parametrize('platform,name,aces,state,status', [
    (IOS, 'CONVERG_ACL_V4', [permit(), deny()], 'merged', 'PASS'),
    (IOS, 'CONVERG_ACL_V4', [deny(), permit()], 'merged', 'FAIL'),
    (IOS, 'CONVERG_ACL_V4', [permit(10)], 'merged', 'PASS'),
    (IOS, 'CONVERG_ACL_V4', [permit(99)], 'merged', 'FAIL'),
    (IOS, 'CONVERG_ACL_NONE', [permit()], 'merged', 'FAIL'),
    (EOS, 'CONVERG_ACL_V4', [permit(20), deny(30)], 'merged', 'PASS'),
    (EOS, 'CONVERG_ACL_V4', [deny(30), permit(20)], 'merged', 'FAIL'),
    (EOS, 'CONVERG_ACL_V4', [permit(20)], 'replaced', 'FAIL'),
])
def test_eight_registered_prototypes(tmp_path, monkeypatch, platform, name, aces, state, status):
    plan = plan_for(task(platform, aces, name=name, state=state))
    fixture = 'ios_acl_ipv4_pi6.txt' if platform == IOS else 'eos_acl_ipv4_veos_pe1.json'
    # The prototype predates the paired configuration capture. The empty config
    # response tests these entry-only claims without inventing device remark text.
    sealed, fragments = retained(plan, {f.LIST: (FIXTURES / fixture).read_text(), f.CONFIG: ''})
    run, body = publish(tmp_path, monkeypatch, sealed, fragments, status)
    expected = next(item.expected['entries'] for item in plan.obligations if 'entries' in item.expected)
    stored = next(item['expected']['entries'] for item in body['obligations'] if 'entries' in item['expected'])
    assert isinstance(stored, list) and c.values_equal(stored, f.json_value(expected))
    assert spool.read_document(run, 'verdict')['status'] == status


@pytest.mark.parametrize('platform', [IOS, EOS])
@pytest.mark.parametrize('afi', ['ipv4', 'ipv6'])
def test_each_cell_plans(platform, afi):
    ace = permit(10)
    ace['source'] = {'any': True}
    plan = plan_for(task(platform, [ace], afi=afi))
    assert {item.read_id for item in plan.reads} == ({f.LIST, f.CONFIG} if platform == IOS else {f.LIST})
    assert {item.cell.to_dict()['afi'] for item in plan.reads} == {afi}


def test_grouped_digest_has_one_declared_format():
    assert f.remark_digest('hello') == 'sha256:2cf24dba5fb0a30e:26e83b2ac5b9e29e:1b161e5c1fa7425e:73043362938b9824'
    assert f.is_remark_digest(f.remark_digest('hello'))
    assert not f.is_remark_digest('sha256:' + 'a' * 64)
    artifact._validate_expected({'entries': [{'kind': 'remark', 'remark': f.remark_digest('hello')}]}, 'expected')


@pytest.mark.parametrize('platform', [IOS, EOS])
def test_registered_parsers_validate_all_captures(platform):
    from test_acl_real_captures import EOS_READS, IOS_READS
    source = IOS_READS if platform == IOS else EOS_READS
    for read in bindings.get('acl', platform).reads:
        parser = (ios_acl.parse_config if read.read_id == f.CONFIG else
                  (ios_acl if platform == IOS else eos_acl).parse_ipv4_lists if read.cell == acl.CELLS[0] else
                  (ios_acl if platform == IOS else eos_acl).parse_ipv6_lists)
        for capture in source[parser]:
            read.schema(read.parse((FIXTURES / capture).read_text()))


def test_numeric_names_from_real_device_captures():
    ios = ios_acl.parse_ipv4_lists((FIXTURES / 'ios_acl_names_numeric.txt').read_text())['CV_NAMES']['entries']
    eos = eos_acl.parse_ipv4_lists((FIXTURES / 'eos_acl_names_numeric.json').read_text())['CV_NAMES']['entries']
    assert len(ios) == len(eos) == 46
    assert ios == eos
    assert ios[0]['dst_ports'] == ['eq', [514]] and ios[1]['dst_ports'] == ['eq', [514]]
    assert {tuple(entry['icmp']) for entry in ios[2:]} == set(f.IOS_ICMP4.entries.values())
    assert 'mobile-redirect' in (FIXTURES / 'ios_acl_names_numeric.txt').read_text()
    assert 'mobile-host-redirect' in (FIXTURES / 'eos_acl_names_numeric.txt').read_text()


@pytest.mark.parametrize('state', ['merged', 'replaced'])
@pytest.mark.parametrize('text_key', ['line', 'ace'])
def test_withheld_text_entry_emits_no_assertion_or_row(state, text_key):
    raw_task = task(EOS, [{'sequence': 70, text_key: 'deny ip any any'}, permit(20)], state=state)
    plan = plan_for(raw_task)
    assert plan.coverage[0]['disposition'] == 'verified'
    withheld = {item['path']: item for item in plan.coverage if item['disposition'] == 'unclaimed'}
    prefix = 'config[0].acls[0].aces[0]'
    for leaf in (prefix + '.sequence', prefix + '.line'):
        assert withheld[leaf]['reason'] == 'unparsed_line_argument'
    assertions = [assertion for intent in plan.intents for assertion in intent.assertions if assertion.attribute == 'entries']
    entry_obligations = [item for item in plan.obligations if 'entries' in item.expected]
    if state == 'replaced':
        assert not assertions and not entry_obligations
        for leaf in raw_task['fields']['leaf_paths']:
            if '.aces[' in leaf:
                assert withheld[leaf]['reason'] == 'unparsed_line_argument'
    else:
        expected = f.json_value(f.eos_entries({'aces': [permit(20)]}, 'ipv4'))
        assert len(assertions) == len(entry_obligations) == 1
        assert f.json_value(assertions[0].value) == expected
        assert f.json_value(entry_obligations[0].expected['entries']) == expected
        for row in entry_obligations[0].rows:
            assert f.json_value(row.expected.items) == expected
    assert 'deny ip any any' not in json.dumps(raw_task)


@pytest.mark.parametrize('state', ['deleted', 'overridden', 'gathered', 'rendered', 'parsed'])
@pytest.mark.parametrize('platform', [IOS, EOS])
def test_unadmitted_states_name_the_gap(platform, state):
    raw_task = task(platform, [permit(10)], state=state)
    plan = planning.build_plan([raw_task], HOSTVARS, preservation_enabled=False)
    assert not plan.intents and not plan.obligations
    assert plan.coverage[0]['reason'] == 'unsupported_state'


@pytest.mark.parametrize('platform', [IOS, EOS])
def test_boolean_key_domain_and_catalogue(platform):
    from ansible_collections.converg.verify.plugins.plugin_utils import catalogue
    binding = bindings.get('acl', platform)
    assert binding.reads and all(read.key_domain is acl.CATEGORY.key_domain for read in binding.reads)
    assert all(type(acl.key_domain(value)) is bool for value in ('ACL', 'role ACL', '', None, 1))
    assert acl.key_domain('ACL') and not acl.key_domain('bad\nname')
    assert not any(read.read_id in ('acl.mac_list', 'acl.attach') for read in binding.reads)
    text = catalogue.render('acl')
    assert 'merged, replaced' in text and 'ACL list' in text
    assert 'running-config' not in text


@pytest.mark.parametrize('platform', [IOS, EOS])
def test_presence_only_preservation_never_claims_endpoint_health(platform):
    raw_task = task(platform, [permit(10 if platform == IOS else 20)])
    plan = planning.build_plan([raw_task], HOSTVARS)
    plan.run_id, plan.observation_started_at = 'acl-preservation', 0
    capture = 'ios_acl_ipv4_pi6.txt' if platform == IOS else 'eos_acl_ipv4_veos_pe1.json'
    sealed, fragments = retained(plan, {f.LIST: (FIXTURES / capture).read_text(), f.CONFIG: ''})
    from ansible_collections.converg.verify.plugins.plugin_utils import deciding
    result = deciding.reconcile(sealed, fragments)
    assert 'HEALTHY_AT_READ' not in str(result.preservation)
    assert 'access lists have no state' in str(result.preservation)


@pytest.mark.parametrize('platform', [IOS, EOS])
def test_unreadable_entries_map_to_derived_order_fields(platform):
    parser = ios_acl.parse_ipv4_lists if platform == IOS else eos_acl.parse_ipv4_lists
    capture = 'ios_acl_ipv4_pi6.txt' if platform == IOS else 'eos_acl_ipv4_veos_pe1.json'
    raw = (FIXTURES / capture).read_text()
    if platform == IOS:
        raw = raw.replace('permit tcp host 192.0.2.1', 'permit unknown-protocol host 192.0.2.1')
    else:
        raw = raw.replace('permit tcp host 192.0.2.1', 'permit unknown-protocol host 192.0.2.1')
    parsed = parser(raw)
    assert parsed.unreadable
    family = acl.decode('device', {f.LIST: parsed}, acl.CELLS[0], unreadable={f.LIST: parsed.unreadable})
    record = family.get(c.SubjectKey('device', acl.CELLS[0], 'CONVERG_ACL_V4'))
    assert {'entries_without_sequence', 'sequence_positions'} <= record.unreadable
    from ansible_collections.converg.verify.plugins.plugin_utils import engine
    from ansible_collections.converg.verify.plugins.plugin_utils.records import Obligation
    item = Obligation('0000000000000001', 'device', acl.EXACT, 'CONVERG_ACL_V4',
                      {'entries': [{'kind': 'entry', 'action': 'permit'}]}, category='acl', cell=acl.CELLS[0])
    row = acl.rows_for(item)[0]
    outcome = engine.evaluate_row(row, record)
    assert outcome.status == c.RowStatus.UNKNOWN and outcome.reason == 'field_unreadable'


@pytest.mark.parametrize('side,field', [('source', 'src_ports'), ('destination', 'dst_ports')])
def test_eos_string_port_range_is_claimed(side, field):
    ace = permit(20)
    ace[side] = {'any': True, 'port_protocol': {'range': '20 30'}}
    raw_task = task(EOS, [ace])
    plan = plan_for(raw_task)
    leaf = f'config[0].acls[0].aces[0].{side}.port_protocol.range'
    coverage = next(item for item in plan.coverage if item.get('path') == leaf)
    assert coverage['disposition'] == 'verified'
    assertions = [assertion for intent in plan.intents for assertion in intent.assertions if assertion.attribute == 'entries']
    assert len(assertions) == 1
    assert f.json_value(assertions[0].value)[0][field] == ['range', [20, 30]]
    entries = next(item for item in plan.obligations if item.kind == acl.ORDERED)
    assert f.json_value(entries.expected['entries'])[0][field] == ['range', [20, 30]]
