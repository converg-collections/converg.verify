"""Shared configuration values must be secret-free through observation and enforcement."""
import json
import secrets
import string
from copy import deepcopy
from dataclasses import replace
from time import monotonic
from types import SimpleNamespace

import pytest
from ansible.errors import AnsibleError
from ansible_collections.converg.verify.plugins.action import decide as decide_action
from ansible_collections.converg.verify.plugins.action import observe as observe_action
from ansible_collections.converg.verify.plugins.plugin_utils import (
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
from ansible_collections.converg.verify.plugins.plugin_utils.categories import bgp
from ansible_collections.converg.verify.plugins.plugin_utils.packs import eos, ios
from ansible_collections.converg.verify.plugins.plugin_utils.packs import interface_blocks as ib
from ansible_collections.converg.verify.plugins.plugin_utils.packs.base import PackError
from ansible_collections.converg.verify.plugins.plugin_utils.records import Obligation
from support.ledger import anchor_run
from test_deciding import action, enforce_action
from test_seal_logic import HOSTVARS, bgp_task


@pytest.fixture(autouse=True)
def clean_spool():
    spool.close_run()
    spool.clear_capture_failure()
    yield
    spool.close_run()
    spool.clear_capture_failure()


def projected_plan(monkeypatch, platform, key):
    read = bindings.read_for(platform, ib.PLATFORM_INTERFACES, c.Cell())
    fields = (c.FactField('admin_down', c.Role.CONFIG, lambda v: type(v) is bool),)

    def decode(device, values, cell, *, unreadable):
        return c.FamilyFacts(tuple(c.FactRecord(c.SubjectKey(device, cell, name), fields,
            {'admin_down': record['admin_down']}) for name, record in values[read.read_id].items()))

    def rows(item):
        return (c.Row(item.subject, 'admin_down', c.Equals(False), c.Polarity.ASSERTED,
                      'point', 'point', read.read_id),)

    category = replace(bgp.CATEGORY, name='lag', cells=(), fields=fields,
        key_domain=lambda v: isinstance(v, str) and bool(v), decode=decode, rows=rows,
        describe=lambda cell: 'interface configuration',
        kinds=(c.ClaimKind('lag.admin', (read.read_id,), False),),
        preservation=c.PreservationSpec(c.Health('admin_down', c.Equals(False)), None,
                                         lambda cell, count=None: 'interfaces enabled at read'))
    # The future category has its own cell declaration; the shared read stays platform-owned.
    cell_read = c.Read('lag.summary', c.Cell(), 'show membership', lambda raw: {}, True,
                       schema=lambda value: None)
    binding = c.Binding('lag', platform, (cell_read,), (), {})
    monkeypatch.setitem(categories.REGISTRY, 'lag', category)
    monkeypatch.setitem(bindings.REGISTRY, ('lag', platform), binding)
    device = 'ios-01' if platform == ib.IOS else 'eos-01'
    item = Obligation('0000000000000001', device, 'lag.admin', key, cell=c.Cell(), category='lag')
    item = replace(item, rows=rows(item))
    monkeypatch.setattr(obligations, 'derive', lambda intents: [item])
    plan = planning.build_plan([bgp_task(1, device, '10.100.0.2', '65002', '65001')], HOSTVARS,
        sampling_policy=planning.SamplingPolicy(initial_delay=0), preservation_enabled=False)
    plan.run_id, plan.observation_started_at = 'projection-test', 0
    assert not plan.problems
    assert [r.read_id for r in plan.reads] == [ib.PLATFORM_INTERFACES]
    return device, plan


def planted_fixture(platform):
    tokens = ['md5Key42', 'ospfKey29', 'hsrpKey83', '0822455D0A16',
              ''.join(secrets.choice(string.ascii_letters + string.digits) for _ in range(12))]
    key = 'GigabitEthernet3' if platform == ib.IOS else 'Ethernet2'
    indent = ' ' if platform == ib.IOS else '   '
    ipv6 = 'ipv6 traffic-filter' if platform == ib.IOS else 'ipv6 access-group'
    vrf_line = 'vrf forwarding BLUE' if platform == ib.IOS else 'vrf BLUE'
    lines = ['no shutdown', 'channel-group 5 mode active', vrf_line,
             'ip access-group EDGE in', f'{ipv6} EDGE6 out',
             f'ip ospf message-digest-key 1 md5 {tokens[0]}',
             f'ip ospf authentication-key {tokens[1]}',
             f'standby 1 authentication {tokens[2]}',
             f'ppp chap password 7 {tokens[3]}',
             f'neighbor 192.0.2.2 password 7 {tokens[3]}',
             f'future-config {tokens[4]}']
    return key, 'interface ' + key + '\n' + ''.join(indent + line + '\n' for line in lines), tokens


@pytest.mark.parametrize('platform', [ib.IOS, ib.EOS], ids=['ios', 'eos'])
@pytest.mark.parametrize('damage', [None, 'outside', 'attachment', 'indent'],
                         ids=['valid', 'outside-error', 'attachment-error', 'indent-error'])
def test_planted_secrets_through_observe_publish_enforce(monkeypatch, tmp_path, capsys, platform, damage):
    key, raw, tokens = planted_fixture(platform)
    if damage == 'outside':
        raw += 'router ' + tokens[-1] + '\n'
    elif damage == 'attachment':
        raw += '   ip access-group ' + tokens[-1] + ' in trailing\n' if platform == ib.EOS else (
            ' ip access-group ' + tokens[-1] + ' in trailing\n')
    elif damage == 'indent':
        raw = raw.replace('\n ', '\n   ') + ' x ' + tokens[-1] + '\n'
    device, plan = projected_plan(monkeypatch, platform, key)
    run = spool.open_run(base_dir=tmp_path / 'spool')
    spool.seal_run(run)
    plan.run_id, plan.observation_started_at = run.token, monotonic()
    sealed = {**plan.to_dict(), 'digest': plan.digest()}
    spool.write_document(run, 'plan', sealed)
    anchor_run(run)

    class FixtureConnection:
        def __init__(self, socket_path):
            assert socket_path == 'fixture-socket'

        def get(self, *, command):
            assert command == plan.reads[0].command
            return raw

    monkeypatch.setattr(observe_action, 'Connection', FixtureConnection)
    observer = action(observe_action, monkeypatch)
    observer._task.delegate_to = device
    observer._connection = SimpleNamespace(socket_path='fixture-socket')
    observed_result = observer.run()
    anchor_run(run)
    fragment = spool.read_anchored(run, observing.observation_document_name(device))
    for token in tokens:
        assert token not in json.dumps(fragment), "planted secret escaped the parser"
    result = deciding.reconcile(sealed, [fragment])
    assert result.status == ("PASS" if damage is None else "FAIL"), result.summary
    published = action(decide_action, monkeypatch).run()
    anchor_run(run)
    errors = []
    try:
        enforced = action(enforce_action, monkeypatch).run()
    except AnsibleError as error:
        errors.append(str(error))
        enforced = None
    paths = [path for path in tmp_path.rglob('*') if path.is_file()]
    assert any(path.name.startswith('observations_') for path in paths)
    assert any(path.name.startswith('converg-') and path.suffix == '.json' for path in paths)
    captured = capsys.readouterr()
    surfaces = [json.dumps(sealed), json.dumps(fragment), result.summary, str(errors),
                str(enforced), str(observed_result), str(published), captured.out, captured.err, *(path.read_bytes() for path in paths)]
    for token in tokens:
        assert all(token.encode() not in (surface if isinstance(surface, bytes) else surface.encode())
                   for surface in surfaces), 'planted secret escaped the parser'
    if damage is None:
        assert result.status == 'PASS', result.summary
        assert enforced['converg_status'] == 'PASS'
        assert fragment['observations'][0]['rounds'][0]['value'][key] == {
            **ib.empty_record(), 'channel_group': 5, 'channel_mode': 'active',
            'vrf_forwarding': 'BLUE', 'access_group_in': 'EDGE', 'traffic_filter_out': 'EDGE6'}
    else:
        assert result.status == 'FAIL'
        assert errors and enforced is None
    assert run.path.exists()


@pytest.mark.parametrize('platform', [ib.IOS, ib.EOS])
def test_shared_read_has_platform_ownership_and_typed_schema(platform):
    read = bindings.read_for(platform, ib.PLATFORM_INTERFACES, c.Cell())
    assert read in packs.get(platform).shared_reads
    assert read.cell == c.Cell() and not read.enumerates and not read.witnesses
    assert all(read not in binding.reads for binding in bindings.declared())
    assert read is (ios.INTERFACES if platform == ib.IOS else eos.INTERFACES)
    with pytest.raises(ValueError, match='collides'):
        bindings._build_read_registry({('lag', platform): c.Binding('lag', platform, (read,), (), {})})


@pytest.mark.parametrize('field,bad', [('admin_down', 1), ('channel_group', True),
    ('channel_group', '5'), ('channel_group', 0), ('channel_mode', 'secret'),
    ('vrf_forwarding', {}), ('access_group_in', []), ('access_group_out', 7),
    ('traffic_filter_in', True), ('traffic_filter_out', 'name secret'), ('raw', 'secret')])
def test_projection_schema_rejects_bad_fields(field, bad):
    value = {'Ethernet2': {**ib.empty_record(), field: bad}}
    with pytest.raises(ValueError):
        ib.validate_projection(value)


def test_projection_schema_requires_every_field():
    value = {'Ethernet2': ib.empty_record()}
    for field in ib.FIELDS:
        changed = deepcopy(value)
        del changed['Ethernet2'][field]
        with pytest.raises(ValueError):
            ib.validate_projection(changed)


@pytest.mark.parametrize('parser', [ib.parse_ios_blocks, ib.parse_eos_blocks])
def test_error_locations_never_quote_configuration(parser):
    for raw in (None, 'secret-token', ' secret-token',
                'interface Ethernet2\ninterface Ethernet2\n',
                'interface Ethernet2\n   no shutdown\n ip access-group secret-token in\n'):
        with pytest.raises(PackError) as caught:
            parser(raw)
        assert 'secret-token' not in str(caught.value)
        assert 'line ' in str(caught.value) and 'block ' in str(caught.value)
