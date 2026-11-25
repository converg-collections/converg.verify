"""EOS raw capture, admission, publication and replay with installed vendor specs.

Every task/capture pairing here is SYNTHETIC. Device text is read unchanged from
committed captures. Rendered module commands test intake, never device evidence.
"""
import importlib
import json
import re
import socket
from copy import deepcopy
from types import SimpleNamespace

import pytest
from ansible_collections.converg.verify.plugins.callback import capture as capture_module
from ansible_collections.converg.verify.plugins.plugin_utils import (
    adapting,
    bindings,
    classify,
    spool,
)
from ansible_collections.converg.verify.plugins.plugin_utils.bindings import acl_fields as f
from eos_acl_live import ACTION, CONTAINERS, adapter, arguments, capture, publish_record
from test_capture_arguments import callback as callback  # noqa: PLC0414

V4 = {f.LIST: 'eos_acl_ipv4_veos_pe1.json'}
V6 = {f.LIST: 'eos_acl_ipv6_veos_base.json'}


def renderer():
    return importlib.import_module(
        'ansible_collections.arista.eos.plugins.module_utils.network.eos.config.acls.acls')


def rendered_entry(rebuilt):
    module = renderer()
    group = module.remove_empties(rebuilt['config'][0])
    commands = module.add_commands(group)
    # Remove the sequence number only. No command is fed to the evidence reader.
    command = commands[1].split(' ', 1)[1]
    return f.json_value(f.parse_rule(command, f.EOS, group['afi'], standard=False))


def admitted(callback, monkeypatch, tmp_path, raw, captures, status='PASS'):
    record, classified, rebuilt = capture(callback, monkeypatch, raw)
    assert classified.klass == classify.SUPPORTED_CONFIG, classified.reason
    assert not record['fields']['invalid']
    entry = deepcopy(record['fields']['lists'][0]['entries'][0])
    entry.pop('seq')
    assert entry == rendered_entry(rebuilt)
    published = publish_record(tmp_path, monkeypatch, record, captures, status)
    assert published['coverage']
    assert all(item['disposition'] == 'verified' for item in published['coverage'])
    assert {item['path'] for item in published['coverage'] if item['path']} == set(
        record['fields']['leaf_paths'])
    assert any(item['expected'].get('entries') for item in published['obligations'])
    return record, published


def test_plain_permit_rebuilds(callback, monkeypatch, tmp_path):
    admitted(callback, monkeypatch, tmp_path, arguments(), V4)


@pytest.mark.parametrize('side', ['source', 'destination'])
@pytest.mark.parametrize('op,value,canonical', [
    ('eq', '22', [22]), ('neq', '22 80', [22, 80]),
    ('gt', '1024', [1024]), ('lt', '1024', [1024]), ('range', '5900 5910', [5900, 5910]),
    ('eq', 'ssh www', [22, 80]), ('range', 'ssh www', [22, 80]),
    ('eq', 'ftp_data', [20]),
])
def test_each_port_form(callback, monkeypatch, tmp_path, side, op, value, canonical):
    raw = arguments()
    raw['config'][0]['acls'][0]['aces'][0][side]['port_protocol'] = {op: value}
    # Only destination eq 22 matches this capture. The other admitted intentions
    # must produce a real mismatch, with full leaf coverage, against these bytes.
    status = 'PASS' if side == 'destination' and op == 'eq' and value == '22' else 'FAIL'
    record, _ = admitted(callback, monkeypatch, tmp_path, raw, V4, status)
    key = 'src_ports' if side == 'source' else 'dst_ports'
    assert record['fields']['lists'][0]['entries'][0][key] == [op, canonical]


def control_plane_ace(sequence, **extra):
    return {'sequence': sequence, 'grant': 'permit', 'protocol': 'tcp',
            'source': {'any': True}, 'destination': {'any': True}, **extra}


def test_range_matches_capture(callback, monkeypatch, tmp_path):
    ace = control_plane_ace(160, destination={'any': True, 'port_protocol': {'range': '5900 5910'}})
    admitted(callback, monkeypatch, tmp_path, arguments(ace, name='default-control-plane-acl'), V4)


def test_source_digit_known_name(callback, monkeypatch, tmp_path):
    assert socket.getservbyport(179) == 'bgp'
    ace = control_plane_ace(210, source={'any': True, 'port_protocol': {'eq': '179'}})
    record, published = admitted(callback, monkeypatch, tmp_path,
                                 arguments(ace, name='default-control-plane-acl'), V4)
    assert record['fields']['lists'][0]['entries'][0]['src_ports'] == ['eq', [179]]
    entries = [item['expected']['entries'] for item in published['obligations']
               if 'entries' in item['expected']]
    assert entries and entries[0][0]['src_ports'] == ['eq', [179]]


@pytest.mark.parametrize('operator', ['eq', 'neq', 'gt', 'lt'])
@pytest.mark.parametrize('field', ['hop_limit', 'ttl'])
def test_hop_limit_and_ttl(callback, monkeypatch, tmp_path, field, operator):
    afi = 'ipv6' if field == 'hop_limit' else 'ipv4'
    ace = control_plane_ace(30, protocol='udp',
                            destination={'any': True, 'port_protocol': {'eq': 'bfd'}},
                            **{field: {operator: '255'}})
    raw = arguments(ace, afi=afi, name='default-control-plane-acl')
    record, _ = admitted(callback, monkeypatch, tmp_path, raw, V6 if afi == 'ipv6' else V4,
                         'PASS' if operator == 'eq' else 'FAIL')
    assert record['fields']['lists'][0]['entries'][0][field] == [operator, [255]]
    if field == 'ttl':
        spec = importlib.import_module(adapter().argspec_module).AclsArgs.argument_spec
        assert adapting._claimed_path_is_secret_free(spec, CONTAINERS[2].replace('hop_limit', 'ttl') + '.' + operator)


CLOCK_SECONDS = ('started_monotonic', 'ended_monotonic')
CLOCK_STAMPS = ('started_at', 'ended_at', 'timestamp')
UTC_STAMP = re.compile(r'[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{6})?Z')


def without_clock(record):
    """Check the capture clock fields by type, then blank them for the text scan.

    The monotonic clock counts seconds since boot, so a young host can record the
    same digits as a hidden number. Strict types keep these fields from carrying one.
    """
    paired = record['start_status'] == 'paired'
    for key in CLOCK_SECONDS:
        value = record[key]
        if key.startswith('started') and not paired:
            assert value is None, f'clock field {key} is set without a paired start'
        else:
            assert isinstance(value, int | float) and not isinstance(value, bool), (
                f'clock field {key} is not a number')
    for key in CLOCK_STAMPS:
        value = record[key]
        if key.startswith('started') and not paired:
            assert value is None, f'clock field {key} is set without a paired start'
        else:
            assert isinstance(value, str) and UTC_STAMP.fullmatch(value), (
                f'clock field {key} is not a UTC timestamp')
    return {key: None if key in CLOCK_SECONDS + CLOCK_STAMPS else value
            for key, value in record.items()}


def scanned_file(path):
    if path.name != spool.TASKS_FILE:
        return path.read_text()
    # The capture file holds the same records, so it gets the same clock rule.
    return '\n'.join(json.dumps(without_clock(json.loads(line)))
                     for line in path.read_text().splitlines())


def refused(callback, monkeypatch, tmp_path, raw, reason, *, hidden=()):
    record, classified, _ = capture(callback, monkeypatch, raw)
    assert classified.klass == classify.UNSUPPORTED
    assert classified.availability_reason == 'no_admission_for_leaf'
    assert reason in classified.reason
    assert reason in record['fields']['refusals'].values()
    published = publish_record(tmp_path, monkeypatch, record, {}, 'FAIL')
    assert not published['findings']
    assert not published['obligations']
    assert all(item['disposition'] == 'unclaimed' for item in published['coverage'])
    assert all(item['reason'] == classified.availability_reason for item in published['coverage'])
    for value in hidden:
        # Numeric payloads must not be mistaken for substrings of run IDs or hashes.
        pattern = (rf"(?<![A-Za-z0-9_]){re.escape(value)}(?![A-Za-z0-9_])"
                   if value.isdigit() else re.escape(value))
        for text in (json.dumps(without_clock(record)), classified.reason, json.dumps(published)):
            assert re.search(pattern, text) is None
        for path in tmp_path.rglob('*'):
            if path.is_file():
                assert re.search(pattern, scanned_file(path)) is None
    return record, published


def test_source_digit_unmapped_name(callback, monkeypatch, tmp_path):
    # Pin the synthetic service mapping instead of relying on the host database.
    name = 'us-cli'
    monkeypatch.setattr(socket, 'getservbyport', lambda number: name)
    assert name not in f.EOS.ports[6].entries
    raw = arguments()
    raw['config'][0]['acls'][0]['aces'][0]['source']['port_protocol'] = {'eq': '8082'}
    refused(callback, monkeypatch, tmp_path, raw, 'eos_port_name_unmapped', hidden=('8082', name))


def refused_port_179(callback, monkeypatch, tmp_path, service):
    monkeypatch.setattr(socket, 'getservbyport', lambda number: service)
    raw = arguments()
    raw['config'][0]['acls'][0]['aces'][0]['source']['port_protocol'] = {'eq': '179'}
    return refused(callback, monkeypatch, tmp_path, raw, 'eos_port_name_unmapped',
                   hidden=('179', service))


@pytest.mark.parametrize('service', ['ssh', 'UNADMITTED_SERVICE'])
def test_source_name_must_map_to_same_number(callback, monkeypatch, tmp_path, service):
    refused_port_179(callback, monkeypatch, tmp_path, service)


def test_hidden_number_scan_skips_the_clock(callback, monkeypatch, tmp_path):
    # A host that has been up 179.5 seconds puts the hidden port in the clock fields.
    monkeypatch.setattr(capture_module, 'time', SimpleNamespace(monotonic=lambda: 179.5))
    record, _ = refused_port_179(callback, monkeypatch, tmp_path, 'ssh')
    assert record['ended_monotonic'] == 179.5


class Instant:
    def __init__(self, text):
        self.text = text

    def isoformat(self):
        return self.text


@pytest.mark.parametrize('clock,attribute', [
    ('time', SimpleNamespace(monotonic=lambda: '179.5')),
    ('datetime', SimpleNamespace(now=lambda zone: Instant('2026-11-24T22:51:17.179000 179'))),
])
def test_hidden_number_in_a_clock_field_is_still_refused(callback, monkeypatch, tmp_path,
                                                         clock, attribute):
    monkeypatch.setattr(capture_module, clock, attribute)
    with pytest.raises(AssertionError, match='clock field'):
        refused_port_179(callback, monkeypatch, tmp_path, 'ssh')


def test_source_lookup_failure_keeps_number(callback, monkeypatch, tmp_path):
    def missing(number):
        raise OSError('not registered')

    monkeypatch.setattr(socket, 'getservbyport', missing)
    raw = arguments()
    raw['config'][0]['acls'][0]['aces'][0]['source']['port_protocol'] = {'eq': '50702'}
    record, _ = admitted(callback, monkeypatch, tmp_path, raw, V4, 'FAIL')
    assert record['fields']['lists'][0]['entries'][0]['src_ports'] == ['eq', [50702]]


@pytest.mark.parametrize('value', ['22 80', '5900 5910'])
def test_source_multiport_skips_service_lookup(callback, monkeypatch, tmp_path, value):
    def forbidden(number):
        pytest.fail('the module does not look up separate words in a port string')

    monkeypatch.setattr(socket, 'getservbyport', forbidden)
    raw = arguments()
    op = 'eq' if value == '22 80' else 'range'
    raw['config'][0]['acls'][0]['aces'][0]['source']['port_protocol'] = {op: value}
    admitted(callback, monkeypatch, tmp_path, raw, V4, 'FAIL')


@pytest.mark.parametrize('side', ['source', 'destination'])
@pytest.mark.parametrize('spec,reason,hidden', [
    ({'unknown': 'UNADMITTED_VALUE'}, 'operator_unsupported', ('UNADMITTED_VALUE',)),
    ({'eq': '22', 'unknown': None}, 'operator_unsupported', ()),
    ({'eq': '22', 'unknown': False}, 'operator_unsupported', ()),
    ({'eq': '22', 'gt': '20'}, 'operator_count', ()),
    ({'eq': 22}, 'value_not_string', ()),
    ({'eq': False}, 'value_not_string', ()),
    ({'eq': ['UNADMITTED_VALUE']}, 'value_not_string', ('UNADMITTED_VALUE',)),
    ({'range': {'start': 'UNADMITTED_VALUE', 'end': '5910'}}, 'value_not_string', ('UNADMITTED_VALUE',)),
    ({'eq': 'UNADMITTED_VALUE'}, 'name_unmapped', ('UNADMITTED_VALUE',)),
    ({'eq': '22\nUNADMITTED_VALUE'}, 'value_invalid', ('UNADMITTED_VALUE',)),
    ({'range': '5900'}, 'value_count', ()),
    ({'range': '5910 5900'}, 'value_invalid', ()),
    ({'gt': '22 80'}, 'value_count', ()),
    ({'lt': '22 80'}, 'value_count', ()),
    ({'eq': '1 2 3 4 5 6 7 8 9 10 11'}, 'value_count', ()),
    ({'eq': '65536'}, 'value_invalid', ('65536',)),
    ({'eq': ''}, 'value_invalid', ()),
])
def test_invalid_ports_are_refused(callback, monkeypatch, tmp_path, side, spec, reason, hidden):
    raw = arguments()
    raw['config'][0]['acls'][0]['aces'][0][side]['port_protocol'] = spec
    refused(callback, monkeypatch, tmp_path, raw, 'eos_port_' + reason, hidden=hidden)


@pytest.mark.parametrize('spec,reason,hidden', [
    ({'eq': 64}, 'value_not_string', ()),
    ({'eq': False}, 'value_not_string', ()),
    ({'eq': None}, 'value_not_string', ()),
    ({'range': '1 5'}, 'operator_unsupported', ()),
    ({'unknown': 'UNADMITTED_VALUE'}, 'operator_unsupported', ('UNADMITTED_VALUE',)),
    ({'eq': '64', 'unknown': False}, 'operator_unsupported', ()),
    ({'eq': '64', 'gt': '1'}, 'operator_count', ()),
    ({'eq': '64 65'}, 'value_invalid', ()),
    ({'eq': '256'}, 'value_invalid', ()),
    ({'eq': '64\nUNADMITTED_VALUE'}, 'value_invalid', ('UNADMITTED_VALUE',)),
    ({'eq': {'private': 'UNADMITTED_VALUE'}}, 'value_not_string', ('UNADMITTED_VALUE',)),
])
def test_invalid_hop_limit_is_refused(callback, monkeypatch, tmp_path, spec, reason, hidden):
    raw = arguments(afi='ipv6')
    raw['config'][0]['acls'][0]['aces'][0]['source'] = {'any': True}
    raw['config'][0]['acls'][0]['aces'][0]['hop_limit'] = spec
    refused(callback, monkeypatch, tmp_path, raw, 'eos_hop_limit_' + reason, hidden=hidden)


def test_all_registered_claims_resolve(callback, tmp_path):
    # Outside-ACL failures: none on the installed vendor specs. Audit every adapter;
    # do not reduce this assertion to ACL unless a reported external failure exists.
    audit = {}
    for binding in bindings.declared():
        for action_name, registered in binding.adapters.items():
            spec = getattr(importlib.import_module(registered.argspec_module),
                           registered.argspec_class).argument_spec
            audit[action_name] = {'claims': len(registered.claimed_fields), 'unresolved': [
                path for path in registered.claimed_fields
                if not adapting._claimed_path_is_secret_free(spec, path)]}
    (tmp_path / 'adapter-audit.json').write_text(json.dumps(audit, indent=2) + '\n')
    assert len(audit) >= 31
    assert not {name: data['unresolved'] for name, data in audit.items() if data['unresolved']}
    assert ACTION in audit
    assert all(path in adapter().claimed_fields for path in CONTAINERS)


@pytest.mark.parametrize('container', ['source', 'destination', 'hop_limit'])
def test_refusal_messages_do_not_show_values(callback, monkeypatch, tmp_path, capsys, caplog,
                                             container):
    raw = arguments(afi='ipv6')
    ace = raw['config'][0]['acls'][0]['aces'][0]
    ace['source'] = {'any': True}
    bad = {'UNADMITTED_KEY\n': 'UNADMITTED_VALUE'}
    if container == 'hop_limit':
        ace[container] = bad
    else:
        ace[container]['port_protocol'] = bad
    domain = 'hop_limit' if container == 'hop_limit' else 'port'
    refused(callback, monkeypatch, tmp_path, raw, 'eos_' + domain + '_operator_unsupported',
            hidden=('UNADMITTED_KEY', 'UNADMITTED_VALUE'))
    output = capsys.readouterr()
    for text in (output.out, output.err, caplog.text):
        assert 'UNADMITTED' not in text


def test_destination_digits_never_use_service_lookup(callback, monkeypatch, tmp_path):
    def forbidden(number):
        pytest.fail('the module does not look up destination port numbers')

    monkeypatch.setattr(socket, 'getservbyport', forbidden)
    raw = arguments()
    raw['config'][0]['acls'][0]['aces'][0]['destination']['port_protocol'] = {'eq': '8082'}
    record, _ = admitted(callback, monkeypatch, tmp_path, raw, V4, 'FAIL')
    assert record['fields']['lists'][0]['entries'][0]['dst_ports'] == ['eq', [8082]]


def test_standard_acl_cannot_admit_ports(callback, monkeypatch, tmp_path):
    raw = arguments({'sequence': 20, 'grant': 'permit',
                     'source': {'any': True, 'port_protocol': {'eq': 'UNADMITTED_VALUE'}}})
    raw['config'][0]['acls'][0]['standard'] = True
    refused(callback, monkeypatch, tmp_path, raw, 'eos_port_protocol_unsupported',
            hidden=('UNADMITTED_VALUE',))
