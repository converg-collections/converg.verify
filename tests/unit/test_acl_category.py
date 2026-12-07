"""Registered ACL claims through planning, publication and replay."""
import json
from pathlib import Path
from time import monotonic
from types import SimpleNamespace

import pytest
from ansible.errors import AnsibleError
from ansible_collections.converg.verify.plugins.action import decide as decide_action
from ansible_collections.converg.verify.plugins.action import observe as observe_action
from ansible_collections.converg.verify.plugins.plugin_utils import (
    adapters,
    artifact,
    bindings,
    deciding,
    observing,
    planning,
    spool,
)
from ansible_collections.converg.verify.plugins.plugin_utils import contract as c
from ansible_collections.converg.verify.plugins.plugin_utils.bindings import acl_fields as f
from ansible_collections.converg.verify.plugins.plugin_utils.bindings import eos_acl, ios_acl
from ansible_collections.converg.verify.plugins.plugin_utils.categories import acl
from ansible_collections.converg.verify.plugins.plugin_utils.records import Acquisition, Observation
from read_fixtures import timing
from support.ledger import anchor_run
from test_capture_arguments import callback as callback  # noqa: PLC0414
from test_deciding import action, enforce_action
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
    raw_task = task(platform, aces, name=name, state=state)
    plan = plan_for(raw_task)
    fixture = 'ios_acl_ipv4_pi6.txt' if platform == IOS else 'eos_acl_ipv4_veos_pe1.json'
    # The prototype predates the paired configuration capture. The empty config
    # response tests these entry-only claims without inventing device remark text.
    sealed, fragments = retained(plan, {f.LIST: (FIXTURES / fixture).read_text(), f.CONFIG: ''})
    run, body = publish(tmp_path, monkeypatch, sealed, fragments, status, records=[raw_task])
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
def test_refused_text_entry_withholds_only_incomplete_claims(state, text_key):
    raw_task = task(EOS, [{'sequence': 70, text_key: 'permit tcp any any eq nosuchport'}, permit(20)], state=state)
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
    assert 'permit tcp any any eq nosuchport' not in json.dumps(raw_task)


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
    assert outcome.status == c.RowStatus.UNKNOWN and outcome.reason == 'uncertified_name'


@pytest.mark.parametrize('side,field', [('source', 'src_ports'), ('destination', 'dst_ports')])
def test_eos_string_port_range_is_claimed(callback, monkeypatch, tmp_path, side, field):
    from eos_acl_live import arguments, capture, publish_record

    # SYNTHETIC raw task against an unchanged capture with different port bounds.
    ace = permit(20)
    ace[side] = {'any': True, 'port_protocol': {'range': '20 30'}}
    raw_task, _, _ = capture(callback, monkeypatch, arguments(ace))
    plan = planning.build_plan([raw_task], {'device-01': {'ansible_network_os': EOS}},
                               preservation_enabled=False)
    leaf = f'config[0].acls[0].aces[0].{side}.port_protocol.range'
    coverage = next(item for item in plan.coverage if item.get('path') == leaf)
    assert coverage['disposition'] == 'verified'
    assertions = [assertion for intent in plan.intents for assertion in intent.assertions if assertion.attribute == 'entries']
    assert len(assertions) == 1
    assert f.json_value(assertions[0].value)[0][field] == ['range', [20, 30]]
    entries = next(item for item in plan.obligations if item.kind == acl.ORDERED)
    assert f.json_value(entries.expected['entries'])[0][field] == ['range', [20, 30]]
    published = publish_record(tmp_path, monkeypatch, raw_task,
                               {f.LIST: 'eos_acl_ipv4_veos_pe1.json'}, 'FAIL')
    assert all(item['disposition'] == 'verified' for item in published['coverage'])


# Field tasks are written independently of the text parser. The keys are device
# lines from the six captures, including their named ports and IPv6 rules.
def eos_field_aces():
    def entry(protocol='ip', source=None, destination=None, **extra):
        return {'grant': 'permit', 'protocol': protocol,
                'source': source or {'any': True}, 'destination': destination or {'any': True}, **extra}

    def port(value):
        return {'any': True, 'port_protocol': {'eq': value}}

    return {
        'remark converg fixture first': {'remark': 'converg fixture first'},
        'permit tcp host 192.0.2.1 any eq ssh': entry('tcp', {'host': '192.0.2.1'}, port('22')),
        'deny ip 198.51.100.0/24 any log': entry(source={'subnet_address': '198.51.100.0/24'}, grant='deny', log=True),
        'permit udp any any eq domain': entry('udp', destination=port('53')),
        'permit icmp any any echo': entry('icmp', protocol_options={'icmp': {'message_type': 8}}),
        'permit tcp any any eq bgp': entry('tcp', destination=port('179')),
        'permit ip 192.0.2.0/24 any': entry(source={'subnet_address': '192.0.2.0/24'}),
        'permit ip 192.0.2.0 0.0.255.0 any': entry(source={'address': '192.0.2.0', 'wildcard_bits': '0.0.255.0'}),
        'permit tcp any any eq 8443': entry('tcp', destination=port('8443')),
        'permit ip any any': entry(),
        'permit tcp any any eq ssh https': entry('tcp', destination=port('22 443')),
        'permit udp any eq bootps any eq bootpc': entry('udp', port('67'), port('68')),
        'remark two spaces': {'remark': 'two spaces'},
        'permit 4 any any': entry('4'),
        'permit ipv6 any any': entry('ipv6'),
        'permit tcp any any eq ssh': entry('tcp', destination=port('22')),
        'remark v6 fixture': {'remark': 'v6 fixture'},
        'deny ipv6 2001:db8::/32 any log': entry('ipv6', {'subnet_address': '2001:db8::/32'}, grant='deny', log=True),
        'permit icmpv6 any any echo-request': entry('icmpv6', protocol_options={'icmpv6': {'message_type': 128}}),
        'permit tcp 2001:db8::/64 any eq ssh': entry('tcp', {'subnet_address': '2001:db8::/64'}, port('22')),
    }


@pytest.mark.parametrize('text_key', ['line', 'ace'])
@pytest.mark.parametrize('capture,count', [
    ('eos_acl_ipv4_veos_pe1.json', 5),
    ('eos_acl_ipv4_veos_pe6.json', 10),
    ('eos_acl_ipv4_veos_pe9.json', 6),
    ('eos_acl_ipv4_veos_pe6r_cv_e6.json', 5),
    ('eos_acl_ipv6_veos_pe8.json', 4),
    ('eos_acl_ipv6_veos_pe6r_cv_e8.json', 2),
])
def test_eos_text_entries_plan_like_fields(capture, count, text_key):
    raw = (FIXTURES / capture).read_text()
    afi = 'ipv6' if 'ipv6' in capture else 'ipv4'
    parsed = (eos_acl.parse_ipv6_lists if afi == 'ipv6' else eos_acl.parse_ipv4_lists)(raw)
    fields = eos_field_aces()
    compared = 0
    for source in json.loads(raw)['aclList']:
        record = parsed[source['name']]
        if record['system']:
            continue
        lines = [{'sequence': rule['sequenceNumber'], text_key: rule['text']} for rule in source['sequence']]
        aces = [{'sequence': rule['sequenceNumber'], **fields[rule['text']]} for rule in source['sequence']]
        line_task = task(EOS, lines, name=source['name'], afi=afi, extra={'standard': source['standard']})
        plans = [plan_for(line_task), plan_for(task(EOS, aces, name=source['name'], afi=afi,
                                                  extra={'standard': source['standard']}))]
        expected = [{key: value for key, value in entry.items() if key != 'hits'} for entry in record['entries']]
        for plan in plans:
            assertions = [assertion for intent in plan.intents for assertion in intent.assertions if assertion.attribute == 'entries']
            obligations = [item for item in plan.obligations if item.kind == acl.ORDERED]
            assert len(assertions) == len(obligations) == 1
            assert c.values_equal(f.json_value(assertions[0].value), expected)
            assert c.values_equal(f.json_value(obligations[0].expected['entries']), expected)
            assert len(obligations[0].rows) == 1
            assert c.values_equal(f.json_value(obligations[0].rows[0].expected.items), expected)
        for index in range(len(lines)):
            leaf = f'config[0].acls[0].aces[{index}].line'
            coverage = [item for item in plans[0].coverage if item.get('path') == leaf]
            assert len(coverage) == 1 and coverage[0]['disposition'] == 'verified'
        assert not any(leaf.endswith('.ace') for leaf in line_task['fields']['leaf_paths'])
        assert not any(item['disposition'] == 'unclaimed' for item in plans[0].coverage)
        compared += len(lines)
    assert compared == count


@pytest.mark.parametrize('text_key', ['line', 'ace'])
def test_all_refused_merged_entries_claim_only_list_presence(text_key):
    raw_task = task(EOS, [{'sequence': 70, text_key: 'permit tcp any any eq nosuchport'},
                          {'sequence': 80, text_key: 'not-an-acl-rule'}])
    assert 'entries' not in raw_task['fields']['lists'][0]
    plan = plan_for(raw_task)
    assert all(assertion.attribute != 'entries' for intent in plan.intents for assertion in intent.assertions)
    assert [item.kind for item in plan.obligations] == [acl.PRESENT]
    assert all(row.field != 'entries' for item in plan.obligations for row in item.rows)
    withheld = {item['path']: item for item in plan.coverage if item['disposition'] == 'unclaimed'}
    for leaf in raw_task['fields']['leaf_paths']:
        if '.aces[' in leaf:
            assert withheld[leaf]['reason'] == 'unparsed_line_argument'


@pytest.mark.parametrize('ace,leaf', [
    ({'sequence': 0, 'line': 'permit ip any any'}, 'sequence'),
    ({'sequence': 10, 'line': 'permit ip any any', 'ace': 'deny ip any any'}, 'ace'),
    ({'sequence': 10, 'line': 'permit ip any any', 'unknown': True}, 'unknown'),
    ({'sequence': 10, 'grant': 'permit', 'protocol': 'tcp', 'source': {'any': True},
      'destination': {'any': True, 'port_protocol': {'eq': 'nosuchport'}}}, 'destination.port_protocol.eq'),
])
def test_only_line_leaf_errors_are_withheld(ace, leaf):
    raw_task = task(EOS, [ace])
    assert raw_task['fields']['invalid'] == ['config[0].acls[0].aces[0].' + leaf]
    assert raw_task['fields']['unclaimed'] == {}
    plan = planning.build_plan([raw_task], HOSTVARS, preservation_enabled=False)
    assert not plan.intents and not plan.obligations


def observe_and_publish_acl(tmp_path, monkeypatch, raw_task, plan, capture, status):
    device = plan.reads[0].device
    run = spool.open_run(base_dir=tmp_path / 'spool')
    spool.append_task(run, raw_task)
    spool.seal_run(run)
    plan.run_id, plan.observation_started_at = run.token, monotonic()
    spool.write_document(run, 'plan', {**plan.to_dict(), 'digest': plan.digest()})
    anchor_run(run)
    commands = {read.command: (FIXTURES / capture).read_text() for read in plan.reads}

    class FixtureConnection:
        def __init__(self, socket_path):
            assert socket_path == 'fixture-socket'

        def get(self, *, command):
            return commands[command]

    monkeypatch.setattr(observe_action, 'Connection', FixtureConnection)
    observer = action(observe_action, monkeypatch)
    observer._task.delegate_to = device
    observer._connection = SimpleNamespace(socket_path='fixture-socket')
    observed = observer.run()
    assert not observed.get('failed'), observed
    anchor_run(run)
    sealed = spool.read_document(run, 'plan')
    fragment = spool.read_anchored(run, observing.observation_document_name(device))
    result = deciding.reconcile(sealed, [fragment])
    assert result.status == status, result.summary
    published = action(decide_action, monkeypatch).run()
    anchor_run(run)
    assert spool.read_document(run, 'verdict')['status'] == status
    body, _ = deciding.build_body_and_counts(sealed, [fragment])
    replay = artifact.recomputed_result(result, body)
    assert replay['status'] == status and replay['failure_codes'] == result.codes
    stored_plan, fragments, problems = deciding.load_evidence(run)
    assert not problems
    replayed = deciding.reconcile(stored_plan, fragments, run_id=run.token)
    assert replayed.status == status and replayed.codes == result.codes
    assert [item.to_dict() for item in replayed.findings] == [item.to_dict() for item in result.findings]
    if status == 'PASS':
        enforced = action(enforce_action, monkeypatch).run()
        assert enforced['converg_status'] == 'PASS'
    else:
        assert result.codes == ['STATE_MISMATCH']
        with pytest.raises(AnsibleError, match='STATE_MISMATCH') as caught:
            action(enforce_action, monkeypatch).run()
        enforced = str(caught.value)
    return result, [observed, published, enforced, sealed, body, replay]


@pytest.mark.parametrize('text_key', ['line', 'ace'])
@pytest.mark.parametrize('text,status', [('converg fixture first', 'PASS'), ('private intended remark', 'FAIL')])
def test_eos_line_remark_is_a_digest_everywhere(tmp_path, monkeypatch, capsys, text_key, text, status):
    raw_task = task(EOS, [{'sequence': 10, text_key: 'remark ' + text}])
    expected = [{'seq': 10, 'kind': 'remark', 'remark': f.remark_digest(text)}]
    assert raw_task['fields']['lists'][0]['entries'] == expected
    plan = plan_for(raw_task)
    entry = next(item for item in plan.obligations if item.kind == acl.ORDERED)
    assert f.json_value(entry.expected['entries']) == expected
    assert f.json_value(entry.rows[0].expected.items) == expected
    result, surfaces = observe_and_publish_acl(tmp_path, monkeypatch, raw_task, plan, 'eos_acl_ipv4_veos_pe9.json', status)
    captured = capsys.readouterr()
    surfaces += [raw_task, plan.to_dict(), result.summary, [finding.to_dict() for finding in result.findings],
                 captured.out, captured.err]
    surfaces += [path.read_bytes().decode(errors='replace') for path in tmp_path.rglob('*') if path.is_file()]
    assert all(text not in str(surface) for surface in surfaces)


@pytest.mark.parametrize('state', ['merged', 'replaced'])
@pytest.mark.parametrize('capture,status', [
    ('eos_acl_ipv4_veos_pe9.json', 'PASS'),
    ('eos_acl_ipv4_veos_m4_after.json', 'PASS'),
    ('eos_acl_ipv4_veos_ne1.json', 'FAIL'),
])
def test_eos_line_entries_through_observe_publish_and_recompute(tmp_path, monkeypatch, capture, status, state):
    payload = json.loads((FIXTURES / 'eos_acl_ipv4_veos_pe9.json').read_text())
    source = next(item for item in payload['aclList'] if item['name'] == 'CONVERG_ACL_V4')
    aces = [{'sequence': rule['sequenceNumber'], 'line': rule['text']} for rule in source['sequence']]
    raw_task = task(EOS, aces, state=state)
    plan = plan_for(raw_task)
    assert any(item.kind == (acl.EXACT if state == 'replaced' else acl.ORDERED) for item in plan.obligations)
    result, _ = observe_and_publish_acl(tmp_path, monkeypatch, raw_task, plan, capture, status)
    if status == 'FAIL':
        assert result.codes == ['STATE_MISMATCH']
