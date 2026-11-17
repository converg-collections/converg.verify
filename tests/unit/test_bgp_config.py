"""The BGP configuration read keeps a typed projection and never a configuration line."""
import json
import secrets
from pathlib import Path
from types import SimpleNamespace

import pytest
from ansible.plugins.action import ActionBase
from ansible_collections.converg.verify.plugins.action import baseline as baseline_action
from ansible_collections.converg.verify.plugins.plugin_utils import baseline, bindings, spool
from ansible_collections.converg.verify.plugins.plugin_utils import contract as c
from ansible_collections.converg.verify.plugins.plugin_utils.bindings import eos_bgp, ios_bgp
from ansible_collections.converg.verify.plugins.plugin_utils.categories import bgp
from ansible_collections.converg.verify.plugins.plugin_utils.packs.base import PackError

FIXTURES = Path(__file__).parent / 'fixtures'
CONFIG = FIXTURES / 'bgp_config'
IOS, EOS = 'cisco.ios.ios', 'arista.eos.eos'
PARSE = {IOS: ios_bgp.parse_config, EOS: eos_bgp.parse_config}


def neighbor(remote_as, *, shutdown=False, description=False, on=(), off=(), through='neighbor_lines',
             graceful=False):
    return {'remote_as': remote_as, 'shutdown': shutdown, 'description_present': description,
            'activated': {**dict.fromkeys(on, True), **dict.fromkeys(off, False)}, 'configured_through': through,
            **({'shutdown_graceful': True} if graceful else {})}


V4, V6 = 'ipv4 unicast', 'ipv6 unicast'


def scope(local_as, router_id, neighbors, *, log=True, default=True):
    return {'local_as': local_as, 'router_id': router_id, 'log_neighbor_changes': log,
            'default_ipv4_unicast': default, 'neighbors': neighbors}


PROJECTIONS = {
    (IOS, 'ios_running_bgp_established.txt'): {'default': scope(65001, '10.100.255.1', {
        '10.100.0.2': neighbor(65002, on=(V4,))})},
    (IOS, 'ios_running_bgp_no_neighbors.txt'): {'default': scope(65001, '10.100.255.1', {})},
    # IOS prints no line for an unset log-neighbor-changes; this capture prints it, so it is set.
    (IOS, 'bgp_config/ios_no_default_ipv4.txt'): {'default': scope(65001, '10.100.255.1', {
        '10.255.93.3': neighbor(65093, on=(V4, V6)),
        '10.255.93.4': neighbor(65094),
        '10.255.93.7': neighbor(65097, on=(V4,)),
        # IOS prints the IPv6 address in capitals; the key is its canonical form.
        '2001:db8:93::9': neighbor(65099, on=(V6,))}, default=False)},
    # The VRF address family's neighbors (10.255.92.x) belong to another cell.
    (IOS, 'bgp_config/ios_vrf_address_family.txt'): {'default': scope(65001, '10.100.255.1', {
        '10.255.93.3': neighbor(65093, on=(V4,)),
        '10.255.93.4': neighbor(65094, off=(V4,))})},
    (IOS, 'bgp_config/ios_multihop.txt'): {'default': scope(65001, '10.100.255.1', {
        '10.100.253.2': neighbor(65002, shutdown=True),
        '10.100.254.2': neighbor(65002),
        '10.100.255.2': neighbor(65002)})},
    # A graceful line is kept apart from a plain shutdown: the session stays up until its timer ends.
    (IOS, 'bgp_config/ios_shutdown_graceful.txt'): {'default': scope(65001, '10.100.255.1', {
        '10.100.0.2': neighbor(65002, on=(V4,), graceful=True)})},
    # EOS prints log-neighbor-changes and default ipv4-unicast only when they are turned off.
    (EOS, 'eos_running_bgp_established.txt'): {'default': scope(65002, '10.100.255.2', {
        '10.100.0.1': neighbor(65001, on=(V4,))})},
    (EOS, 'eos_running_bgp_no_neighbors.txt'): {'default': scope(65002, '10.100.255.2', {})},
    (EOS, 'bgp_config/eos_vrf_noif.txt'): {
        'default': scope(64512, '192.168.126.2', {
            '10.255.93.3': neighbor(65093),
            '10.255.93.4': neighbor(65094, off=(V4,)),
            '192.168.126.10': neighbor(64513, shutdown=True, on=(V4,))}),
        'CVAF': scope(64512, '10.255.91.1', {
            '10.255.92.2': neighbor(65092, on=(V4,)),
            '10.255.92.3': neighbor(65093, shutdown=True),
            '10.255.92.4': neighbor(65094, on=(V6,), off=(V4,)),
            '10.255.92.5': neighbor(65095)})},
    (EOS, 'bgp_config/eos_vrf_families.txt'): {
        'default': scope(65002, '10.100.255.2', {
            '10.255.93.3': neighbor(65093, on=('evpn', 'ipv4 labeled-unicast', 'ipv4 multicast'))}),
        # 10.255.92.6 is printed only in an activation statement; it is still configured.
        'CVAF': scope(65002, '10.255.95.2', {
            '10.255.92.6': neighbor(None, on=(V4,), through='activation_only'),
            '10.255.95.1': neighbor(65001, on=(V4,)),
            '2001:db8:92::9': neighbor(65099, on=(V6,))})},
    # The arista.eos module's own sample: a router ospf block before router bgp, two peer
    # groups (one with a password), and a VRF block with no neighbor.
    (EOS, 'bgp_config/published_eos_module_global.txt'): {
        'default': scope(65535, None, {}), 'vrf01': scope(65535, None, {})},
}


@pytest.mark.parametrize(('platform', 'name'), PROJECTIONS, ids=[name for _platform, name in PROJECTIONS])
def test_configuration_projects_each_capture_to_the_typed_value(platform, name):
    parsed = PARSE[platform]((FIXTURES / name).read_text())
    assert not isinstance(parsed, c.ParseResult) or not parsed.unreadable
    assert parsed == {'vrfs': PROJECTIONS[platform, name]}
    bgp.validate_config(parsed)


def test_configuration_fixture_hashes_match_their_provenance():
    import hashlib
    manifest = json.loads((CONFIG / 'provenance.json').read_text())
    assert sorted(entry['fixture'] for entry in manifest) == sorted(
        path.name for path in CONFIG.iterdir() if path.suffix == '.txt')
    for entry in manifest:
        assert hashlib.sha256((CONFIG / entry['fixture']).read_bytes()).hexdigest() == entry['fixture_sha256']


def test_neighbor_printed_only_in_an_address_family_is_configured():
    parsed = eos_bgp.parse_config((CONFIG / 'eos_vrf_families.txt').read_text())
    assert parsed['vrfs']['CVAF']['neighbors']['10.255.92.6'] == neighbor(None, on=(V4,), through='activation_only')


def test_ios_vrf_address_families_are_not_default_neighbors():
    parsed = ios_bgp.parse_config((CONFIG / 'ios_vrf_address_family.txt').read_text())
    assert set(parsed['vrfs']) == {'default'}
    assert set(parsed['vrfs']['default']['neighbors']) == {'10.255.93.3', '10.255.93.4'}


def test_ipv6_neighbor_key_is_canonical():
    parsed = ios_bgp.parse_config((CONFIG / 'ios_no_default_ipv4.txt').read_text())
    assert '2001:db8:93::9' in parsed['vrfs']['default']['neighbors']


def test_no_router_bgp_block_is_an_empty_configuration():
    assert ios_bgp.parse_config('\n') == {'vrfs': {}}
    assert eos_bgp.parse_config('') == {'vrfs': {}}


@pytest.mark.parametrize('platform', [IOS, EOS])
@pytest.mark.parametrize('line', [
    'neighbor interface Ethernet1 peer-group SPINES remote-as 65000',
    'neighbor 10.0.0.0/24 remote-as 65000',
    'neighbor fe80::1%Ethernet1 remote-as 65000',
])
def test_neighbor_line_this_parser_cannot_key_makes_the_read_incomplete(platform, line):
    indent = ' ' if platform == IOS else '   '
    raw = (FIXTURES / ('ios_running_bgp_established.txt' if platform == IOS
                       else 'eos_running_bgp_established.txt')).read_text()
    raw = raw.replace('\n', f'\n{indent}{line}\n', 1)
    parsed = PARSE[platform](raw)
    assert isinstance(parsed, c.ParseResult)
    assert parsed.unreadable == (c.Unreadable('', None, 'unplaceable_line', bgp.UNMODELLED_NEIGHBOR,
                                              bgp.CONFIG_CLOSES),)
    assert 'Ethernet1' not in json.dumps(parsed.value) and '65000' not in json.dumps(parsed.value)


# Each shutdown form the cisco.ios bgp_global template can write with graceful (11.4.2 and 11.7.0
# share it): `shutdown graceful N`, then `community C` and `local-preference`. The second form is
# the line of the module's own published sample (`neighbor 192.0.2.13 shutdown graceful 10
# community 20`); IOS prints a local preference with its value.
GRACEFUL_FORMS = ['shutdown graceful 600', 'shutdown graceful 10 community 20',
                  'shutdown graceful 600 local-preference', 'shutdown graceful 600 local-preference 100',
                  'shutdown graceful 600 community 20 local-preference 100']


@pytest.mark.parametrize('form', GRACEFUL_FORMS)
def test_a_graceful_shutdown_line_keeps_the_neighbor_and_is_never_a_plain_shutdown(form):
    # SYNTHETIC: the committed capture with one graceful line added for its neighbor.
    raw = (FIXTURES / 'ios_running_bgp_established.txt').read_text().replace(
        ' neighbor 10.100.0.2 remote-as 65002\n', f' neighbor 10.100.0.2 remote-as 65002\n neighbor 10.100.0.2 {form}\n')
    parsed = ios_bgp.parse_config(raw)
    assert not isinstance(parsed, c.ParseResult)
    assert parsed == {'vrfs': PROJECTIONS[IOS, 'bgp_config/ios_shutdown_graceful.txt']}
    assert parsed['vrfs']['default']['neighbors']['10.100.0.2']['shutdown'] is False
    bgp.validate_config(parsed)


# The same template writes `community C` and `local-preference` without graceful too: its shutdown
# word does not depend on graceful, and each option is added on its own (11.4.2 and 11.7.0). What
# IOS does with such a line is not measured. It is still a shutdown line, so it is read as a plain
# one: the neighbor then holds a shutdown line, and the no-shutdown-line claim fails. converg makes
# no administrative shutdown claim from the configuration read.
PLAIN_FORMS = ['shutdown community 20', 'shutdown community 20 local-preference', 'shutdown local-preference',
               'shutdown local-preference 100', 'shutdown community 20 local-preference 100']


@pytest.mark.parametrize('form', PLAIN_FORMS)
def test_a_shutdown_line_with_options_and_no_graceful_reads_as_a_plain_shutdown_line(form):
    # SYNTHETIC: the committed capture with one such line added for its neighbor.
    raw = (FIXTURES / 'ios_running_bgp_established.txt').read_text().replace(
        ' neighbor 10.100.0.2 remote-as 65002\n', f' neighbor 10.100.0.2 remote-as 65002\n neighbor 10.100.0.2 {form}\n')
    parsed = ios_bgp.parse_config(raw)
    assert not isinstance(parsed, c.ParseResult)
    assert parsed['vrfs']['default']['neighbors'] == {'10.100.0.2': neighbor(65002, on=(V4,), shutdown=True)}
    (record,) = bgp.configuration_family('ios-01', parsed).records
    assert record.values['shutdown_line'] == 'plain'


@pytest.mark.parametrize('form', ['shutdown graceful', 'shutdown graceful soon', 'shutdown graceful 600 community',
                                  'shutdown graceful 600 weight 5', 'shutdown community', 'shutdown community soon',
                                  'shutdown local-preference soon', 'shutdown now'])
def test_a_shutdown_line_of_no_known_form_fails_the_read(form):
    # SYNTHETIC lines. A form the cisco.ios template cannot write is not read as any shutdown state.
    raw = f'router bgp 65001\n neighbor 10.0.0.1 remote-as 65002\n neighbor 10.0.0.1 {form}\n'
    with pytest.raises(PackError, match='invalid neighbor form'):
        ios_bgp.parse_config(raw)


@pytest.mark.parametrize('value', [True, False])
def test_the_schema_admits_only_a_true_graceful_mark(value):
    parsed = ios_bgp.parse_config((CONFIG / 'ios_shutdown_graceful.txt').read_text())
    parsed['vrfs']['default']['neighbors']['10.100.0.2']['shutdown_graceful'] = value
    if value:
        bgp.validate_config(parsed)
    else:
        with pytest.raises(ValueError, match='shutdown_graceful'):
            bgp.validate_config(parsed)


def test_peer_group_lines_are_dropped_and_leave_the_read_complete():
    parsed = eos_bgp.parse_config((CONFIG / 'published_eos_module_global.txt').read_text())
    assert not isinstance(parsed, c.ParseResult)
    assert 'mypassword' not in json.dumps(parsed)


@pytest.mark.parametrize('value', [
    {'vrfs': {}, 'raw': 'router bgp 65001'},
    {'vrfs': {'default': {**scope(65001, None, {}), 'extra': 'text'}}},
    {'vrfs': {'default': scope(65001, None, {'10.0.0.1': {**neighbor(65002), 'password': 'secret'}})}},
    {'vrfs': {'default': scope(65001, None, {'10.0.0.1': {**neighbor(65002), 'activated': {V4: 'yes'}}})}},
    {'vrfs': {'default': scope(65001, None, {'10.0.0.1': {**neighbor(65002), 'activated': {'Free Text': True}}})}},
    {'vrfs': {'default': scope(65001, None, {'10.0.0.1': {**neighbor(65002), 'shutdown': 'no'}})}},
    {'vrfs': {'default': scope(65001, None, {'10.0.0.1': neighbor('65002')})}},
    {'vrfs': {'default': scope(65001, None, {'neighbor 10.0.0.1 password 7 0822455D0A16': neighbor(65002)})}},
    {'vrfs': {'default': scope(65001, 'Loopback0', {})}},
    {'vrfs': {'default': scope('65001', None, {})}},
    {'vrfs': {'default': {**scope(65001, None, {}), 'log_neighbor_changes': 1}}},
    {'vrfs': {'bad name': scope(65001, None, {})}},
])
def test_configuration_schema_refuses_raw_or_mistyped_values(value):
    with pytest.raises(ValueError, match='bgp configuration'):
        bgp.validate_config(value)


MARKER = 'markerzebraquartz'


@pytest.mark.parametrize(('platform', 'raw'), [
    (IOS, f'router bgp {MARKER}\n'),
    (IOS, 'router bgp 65001\nrouter bgp 65001\n'),
    (IOS, f'router bgp 65001\n neighbor 10.0.0.1 remote-as {MARKER}\n'),
    (IOS, 'router bgp 65001\n neighbor 10.0.0.1 remote-as 65002\n neighbor 10.0.0.1 remote-as 65003\n'),
    (IOS, f' {MARKER} indented before any block\n'),
    (EOS, f'router bgp 65002\n   vrf {MARKER}/x\n'),
    (EOS, 'router bgp 65002\n   vrf CV\n   vrf CV\n'),
    (EOS, f'router bgp 65002\n   vrf CV\n      neighbor 10.0.0.1 remote-as 99999999999{MARKER}\n'),
    (IOS, 'router bgp 0\n'),
    (IOS, 'router bgp 65001\n neighbor 10.0.0.1 remote-as 4294967296\n'),
    (EOS, 'router bgp 1.65536\n'),
])
def test_configuration_error_text_names_line_and_block_only(platform, raw):
    with pytest.raises(PackError) as caught:
        PARSE[platform](raw)
    assert MARKER not in str(caught.value) and '65003' not in str(caught.value)
    assert 'line ' in str(caught.value) and 'block ' in str(caught.value)
    assert caught.value.__suppress_context__ or caught.value.__context__ is None


def test_asdot_numbers_read_as_plain_numbers():
    parsed = ios_bgp.parse_config('router bgp 1.10\n neighbor 10.0.0.1 remote-as 65535.65535\n')
    assert parsed['vrfs']['default']['local_as'] == 65546
    assert parsed['vrfs']['default']['neighbors']['10.0.0.1']['remote_as'] == 4294967295


def test_a_negated_neighbor_line_outside_a_family_sets_nothing():
    # SYNTHETIC: neither capture prints these lines; a negated attribute line sets no attribute.
    raw = ('router bgp 65001\n neighbor 10.0.0.1 remote-as 65002\n no neighbor 10.0.0.1 shutdown\n'
           ' no neighbor 10.0.0.1 description\n')
    assert ios_bgp.parse_config(raw)['vrfs']['default']['neighbors'] == {'10.0.0.1': neighbor(65002)}


@pytest.mark.parametrize(('platform', 'line'), [
    (IOS, ' bgp router-id 2001:db8::1\n'),
    (IOS, ' bgp router-id interface Loopback0\n'),
    (IOS, ' bgp router-id 10.0.0.9\n no bgp router-id 10.0.0.9\n'),
    (EOS, '   router-id 2001:db8::1\n'),
])
def test_router_id_keeps_only_an_ipv4_address(platform, line):
    # SYNTHETIC router-id lines on the smallest block.
    parsed = PARSE[platform]('router bgp 65001\n' + line)
    assert parsed['vrfs']['default']['router_id'] is None
    bgp.validate_config(parsed)


def test_each_platform_fills_its_own_process_defaults():
    ios = ios_bgp.parse_config('router bgp 65001\n')['vrfs']['default']
    eos = eos_bgp.parse_config('router bgp 65001\n')['vrfs']['default']
    assert (ios['log_neighbor_changes'], ios['default_ipv4_unicast']) == (False, True)
    assert (eos['log_neighbor_changes'], eos['default_ipv4_unicast']) == (True, True)


def test_an_eos_vrf_runs_with_the_process_switches_it_does_not_print():
    # SYNTHETIC: the process turns both switches off; one VRF prints its own log setting.
    raw = ('router bgp 65001\n   no bgp default ipv4-unicast\n   no bgp log-neighbor-changes\n'
           '   vrf CV\n      neighbor 10.0.0.1 remote-as 65002\n   vrf CW\n      bgp log-neighbor-changes\n')
    vrfs = eos_bgp.parse_config(raw)['vrfs']
    assert (vrfs['CV']['log_neighbor_changes'], vrfs['CV']['default_ipv4_unicast']) == (False, False)
    assert (vrfs['CW']['log_neighbor_changes'], vrfs['CW']['default_ipv4_unicast']) == (True, False)


def _scope_records(family):
    return {fact.subject.key: dict(fact.values) for fact in family.records}


def test_configuration_family_lists_the_cell_vrf_neighbors_and_the_process():
    value = eos_bgp.parse_config((CONFIG / 'eos_vrf_noif.txt').read_text())
    cell = c.Cell.from_dict({'vrf': 'CVAF', 'afi': 'ipv6', 'safi': 'unicast'})
    family = bgp.decode('eos-01', {bgp.CONFIG_READ: value}, cell)
    assert family.enumerated
    assert _scope_records(family) == {
        '10.255.92.2': {'key': '10.255.92.2', 'local_as': 64512, 'present': True, 'shutdown_line': 'none',
                        'remote_as': 65092,
                        'configured_through': 'neighbor_lines'},
        '10.255.92.3': {'key': '10.255.92.3', 'local_as': 64512, 'present': True, 'shutdown_line': 'plain',
                        'remote_as': 65093,
                        'configured_through': 'neighbor_lines'},
        '10.255.92.4': {'key': '10.255.92.4', 'local_as': 64512, 'present': True, 'shutdown_line': 'none',
                        'remote_as': 65094,
                        'configured_through': 'neighbor_lines'},
        '10.255.92.5': {'key': '10.255.92.5', 'local_as': 64512, 'present': True, 'shutdown_line': 'none',
                        'remote_as': 65095,
                        'configured_through': 'neighbor_lines'}}
    assert dict(family.context.values) == {'key': '', 'local_as': 64512, 'present': True,
                                           'configured_vrfs': ('CVAF', 'default')}
    activation_only = bgp.decode('eos-01', {bgp.CONFIG_READ: eos_bgp.parse_config(
        (CONFIG / 'eos_vrf_families.txt').read_text())}, c.Cell.from_dict({'vrf': 'CVAF', 'afi': 'ipv4', 'safi': 'unicast'}))
    assert dict(activation_only.get(c.SubjectKey('eos-01', activation_only.records[0].subject.cell, '10.255.92.6')).values) \
        == {'key': '10.255.92.6', 'local_as': 65002, 'present': True, 'configured_through': 'activation_only',
            'shutdown_line': 'none'}


def test_a_vrf_without_configuration_is_an_empty_family_without_a_process():
    value = eos_bgp.parse_config((CONFIG / 'eos_vrf_noif.txt').read_text())
    for vrf_value, vrf in ((value, 'NOSUCH'), (eos_bgp.parse_config(''), 'default')):
        family = bgp.decode('eos-01', {bgp.CONFIG_READ: vrf_value},
                            c.Cell.from_dict({'vrf': vrf, 'afi': 'ipv4', 'safi': 'unicast'}))
        assert family.enumerated and family.records == () and family.context is None


def test_an_unkeyed_neighbor_line_leaves_the_family_unenumerated():
    raw = (FIXTURES / 'ios_running_bgp_established.txt').read_text() + ' neighbor 10.0.0.0/24 remote-as 1\n'
    parsed = ios_bgp.parse_config(raw)
    family = bgp.decode('ios-01', {bgp.CONFIG_READ: parsed.value}, bgp.CELL,
                        unreadable={bgp.CONFIG_READ: parsed.unreadable})
    assert not family.enumerated and family.records == ()
    assert family.context.unreadable == frozenset({'*'})
    assert family.context.reason_for('*') == 'unplaceable_line'


def test_configuration_is_never_joined_to_the_session_summary():
    with pytest.raises(ValueError, match='decoded alone'):
        bgp.decode('ios-01', {bgp.CONFIG_READ: {'vrfs': {}}, 'bgp.summary': {'local_as': None, 'neighbors': {}}})


def test_configuration_read_is_declared_on_every_cell_the_summary_reads():
    for platform in (IOS, EOS):
        binding = bindings.get('bgp', platform)
        cells = {read.cell for read in binding.reads if read.read_id == 'bgp.summary'}
        config = [read for read in binding.reads if read.read_id == bgp.CONFIG_READ]
        assert {read.cell for read in config} == cells
        assert all(read.enumerates and read.schema is bgp.validate_config for read in config)
        assert len({read.command for read in config}) == 1
    eos_cell = c.Cell.from_dict({'vrf': 'CVAF', 'afi': 'ipv6', 'safi': 'unicast'})
    read = bindings.read_for(EOS, bgp.CONFIG_READ, eos_cell)
    assert read.command_for({'vrf': 'CVAF'}, eos_cell) == 'show running-config section router bgp'
    assert bindings.read_for(IOS, bgp.CONFIG_READ, bgp.CELL).command == 'show running-config | section ^router bgp'


# A1: every place a captured configuration could carry a secret.
def planted(platform):
    tokens = [secrets.token_urlsafe(9)[:12] for _ in range(5)]
    fixed = ['0822455D0A16', 'plaintextsecret']
    if platform == IOS:
        raw = (FIXTURES / 'ios_running_bgp_established.txt').read_text()
        raw = raw.replace(' bgp router-id 10.100.255.1\n', f' bgp router-id {tokens[0]}\n')
        raw = raw.replace(' neighbor 10.100.0.2 remote-as 65002\n', (
            ' neighbor 10.100.0.2 remote-as 65002\n'
            ' neighbor 10.100.0.2 password 7 0822455D0A16\n'
            ' neighbor 10.100.0.2 password 0 plaintextsecret\n'
            f' neighbor 10.100.0.2 description {tokens[1]}\n'
            f' neighbor 10.100.0.2 route-map {tokens[2]} in\n'
            f' network {tokens[3]}\n'))
        raw += f' neighbor 10.100.0.2 description {tokens[4]}\n'
    else:
        raw = (FIXTURES / 'eos_running_bgp_established.txt').read_text()
        raw = raw.replace('   router-id 10.100.255.2\n', f'   router-id {tokens[0]}\n')
        raw = raw.replace('   neighbor 10.100.0.1 remote-as 65001\n', (
            '   neighbor 10.100.0.1 remote-as 65001\n'
            '   neighbor 10.100.0.1 password 7 0822455D0A16\n'
            '   neighbor 10.100.0.1 password 0 plaintextsecret\n'
            f'   neighbor 10.100.0.1 description {tokens[1]}\n'
            f'   neighbor 10.100.0.1 route-map {tokens[2]} in\n'
            f'   network {tokens[3]}\n'))
        raw = f'router ospf 1\n   ip ospf authentication-key {tokens[4]}\n' + raw
    return raw, tokens + fixed


def _surfaces(*values):
    return [json.dumps(value, default=str) if not isinstance(value, str) else value for value in values]


@pytest.mark.parametrize('platform', [IOS, EOS])
def test_planted_secrets_never_reach_the_projection(platform):
    raw, tokens = planted(platform)
    parsed = PARSE[platform](raw)
    bgp.validate_config(parsed)
    text = json.dumps(parsed)
    assert all(token not in text for token in tokens)
    assert parsed['vrfs']['default']['router_id'] is None
    assert next(iter(parsed['vrfs']['default']['neighbors'].values()))['description_present'] is True


@pytest.fixture
def clean_spool():
    spool.close_run()
    spool.clear_capture_failure()
    yield
    spool.close_run()
    spool.clear_capture_failure()


@pytest.mark.parametrize('platform', [IOS, EOS])
def test_planted_secrets_never_reach_the_baseline_document(monkeypatch, tmp_path, clean_spool, platform):
    raw, tokens = planted(platform)
    vendor = 'ios' if platform == IOS else 'eos'
    summary = (FIXTURES / f"{vendor}_bgp_summary_established.{'txt' if vendor == 'ios' else 'json'}").read_text()
    config_command = bindings.read_for(platform, bgp.CONFIG_READ, bgp.CELL).command
    summary_command = bindings.read_for(platform, 'bgp.summary', bgp.CELL).command
    commands = []

    def reader(socket, command, timeout):
        commands.append(command)
        if command == config_command:
            return raw
        if command == summary_command:
            return summary
        raise RuntimeError('fixture read unavailable')

    run = spool.open_run(base_dir=tmp_path / 'spool')
    monkeypatch.setattr(ActionBase, 'run', lambda *args, **kwargs: {})
    monkeypatch.setattr(baseline_action, '_read', reader)
    plugin = object.__new__(baseline_action.ActionModule)
    device = f'{vendor}-01'
    plugin._task = SimpleNamespace(args={}, delegate_to=device)
    plugin._connection = SimpleNamespace(socket_path='fake')
    result = plugin.run(task_vars={'hostvars': {device: {'ansible_network_os': platform}}})
    assert config_command in commands
    document = spool.read_document(run, baseline.document_name(device))
    observed = next(item for item in document['observations']
                    if any(read['read'] == item['read'] and read['read_id'] == bgp.CONFIG_READ
                           for read in document['reads']))
    assert observed['error'] is None and observed['rounds'][0]['value']['vrfs']['default']['neighbors']
    baseline.inspect(document)
    surfaces = _surfaces(result, document)
    surfaces += [path.read_bytes().decode(errors='replace') for path in tmp_path.rglob('*') if path.is_file()]
    for token in tokens:
        assert all(token not in surface for surface in surfaces), 'configuration text reached the baseline'


@pytest.mark.parametrize('platform', [IOS, EOS], ids=['ios', 'eos'])
@pytest.mark.parametrize('own_first', [False, True])
def test_configured_through_prefers_an_own_line_over_membership(platform, own_first):
    indent = ' ' if platform == IOS else '   '
    group = 'peer-group' if platform == IOS else 'peer group'
    member = f'{indent}neighbor 10.9.9.9 {group} PG\n'
    own = f'{indent}neighbor 10.9.9.9 description MEMBER-DESCRIPTION\n'
    raw = f'router bgp 65001\n{indent}neighbor PG {group}\n' + (own + member if own_first else member + own)
    value = PARSE[platform](raw)
    assert value['vrfs']['default']['neighbors']['10.9.9.9']['configured_through'] == 'neighbor_lines'
    assert 'MEMBER-DESCRIPTION' not in json.dumps(value)
    assert 'PG' not in json.dumps(value)


@pytest.mark.parametrize('platform', [IOS, EOS], ids=['ios', 'eos'])
@pytest.mark.parametrize('membership_first', [False, True])
def test_configured_through_prefers_membership_over_activation(platform, membership_first):
    indent = ' ' if platform == IOS else '   '
    child = '  ' if platform == IOS else '      '
    group = 'peer-group' if platform == IOS else 'peer group'
    member = f'{indent}neighbor 10.9.9.9 {group} PG\n'
    activation = f'{indent}address-family ipv4\n{child}neighbor 10.9.9.9 activate\n'
    raw = f'router bgp 65001\n{indent}neighbor PG {group}\n' + (
        member + activation if membership_first else activation + member)
    value = PARSE[platform](raw)
    assert value['vrfs']['default']['neighbors']['10.9.9.9']['configured_through'] == 'peer_group'
    assert set(value['vrfs']['default']['neighbors']) == {'10.9.9.9'}


@pytest.mark.parametrize('platform', [IOS, EOS], ids=['ios', 'eos'])
def test_configured_through_identifies_activation_only_and_reaches_facts(platform):
    indent = ' ' if platform == IOS else '   '
    child = '  ' if platform == IOS else '      '
    raw = f'router bgp 65001\n{indent}address-family ipv4\n{child}neighbor 10.9.9.9 activate\n'
    value = PARSE[platform](raw)
    assert value['vrfs']['default']['neighbors']['10.9.9.9']['configured_through'] == 'activation_only'
    family = bgp.configuration_family('device', value)
    assert family.records[0].values['configured_through'] == 'activation_only'


def test_configured_through_schema_has_exactly_three_words():
    value = PARSE[EOS]('router bgp 65001\n   neighbor 10.9.9.9 remote-as 65099\n')
    data = value['vrfs']['default']['neighbors']['10.9.9.9']
    for word in ('neighbor_lines', 'peer_group', 'activation_only'):
        data['configured_through'] = word
        bgp.validate_config(value)
    data['configured_through'] = 'unknown'
    with pytest.raises(ValueError):
        bgp.validate_config(value)


def test_older_configuration_without_membership_metadata_remains_readable():
    value = PARSE[EOS]('router bgp 65001\n   neighbor 10.9.9.9 remote-as 65099\n')
    for scope in value['vrfs'].values():
        for neighbor in scope['neighbors'].values():
            neighbor.pop('configured_through', None)
    bgp.validate_config(value)
    family = bgp.configuration_family('eos-01', value)
    assert all('configured_through' not in item.values for item in family.records)


# SYNTHETIC lines. A peer group's shutdown line, of any form, may reach its members. converg does not
# yet know whether IOS applies it to a member, so the member's own shutdown line becomes unreadable.
# The projection keeps only that fact, never the group's name or its lines.
GROUP_SHUTDOWN = {'graceful': 'shutdown graceful 600', 'plain': 'shutdown'}


def group_config(platform, group_line, *, member_group='PG', member_first=False, own_line=None):
    indent = ' ' if platform == IOS else '   '
    group = 'peer-group' if platform == IOS else 'peer group'
    lines = [f'neighbor PG {group}', 'neighbor PG remote-as 65002', f'neighbor OTHER {group}']
    if group_line is not None:
        lines.append(f'neighbor PG {group_line}')
    member = [f'neighbor 10.0.0.2 {group} {member_group}'] + ([f'neighbor 10.0.0.2 {own_line}'] if own_line else [])
    lines = member + lines if member_first else lines + member
    return 'router bgp 65001\n' + ''.join(f'{indent}{line}\n' for line in lines)


@pytest.mark.parametrize('platform', [IOS, EOS], ids=['ios', 'eos'])
@pytest.mark.parametrize('member_first', [False, True], ids=['group-first', 'member-first'])
@pytest.mark.parametrize('form', sorted(GROUP_SHUTDOWN))
def test_a_member_of_a_group_with_a_shutdown_line_is_marked(platform, member_first, form):
    value = PARSE[platform](group_config(platform, GROUP_SHUTDOWN[form], member_first=member_first))
    bgp.validate_config(value)
    assert value['vrfs']['default']['neighbors'] == {
        '10.0.0.2': {**neighbor(None, through='peer_group'), 'peer_group_shutdown': True}}
    assert 'PG' not in json.dumps(value)


@pytest.mark.parametrize('platform', [IOS, EOS], ids=['ios', 'eos'])
@pytest.mark.parametrize('case', ['no-group-line', 'other-group', 'negated'])
def test_a_member_whose_group_has_no_shutdown_line_is_not_marked(platform, case):
    raw = {'no-group-line': group_config(platform, None),
           'other-group': group_config(platform, 'shutdown graceful 600', member_group='OTHER'),
           'negated': group_config(platform, None).replace(
               'neighbor PG remote-as 65002\n', 'neighbor PG remote-as 65002\n' + (
                   ' ' if platform == IOS else '   ') + 'no neighbor PG shutdown\n')}[case]
    value = PARSE[platform](raw)
    assert value['vrfs']['default']['neighbors'] == {'10.0.0.2': neighbor(None, through='peer_group')}


@pytest.mark.parametrize('value', [True, False])
def test_the_schema_admits_only_a_true_group_shutdown_mark(value):
    parsed = ios_bgp.parse_config(group_config(IOS, None))
    parsed['vrfs']['default']['neighbors']['10.0.0.2']['peer_group_shutdown'] = value
    if value:
        bgp.validate_config(parsed)
    else:
        with pytest.raises(ValueError, match='peer_group_shutdown'):
            bgp.validate_config(parsed)


INHERITED = ('the peer group of neighbor 10.0.0.2 holds a shutdown line in the running configuration, '
             'which the neighbor may inherit; converg does not yet know whether it does')


@pytest.mark.parametrize('form', sorted(GROUP_SHUTDOWN))
def test_a_member_of_a_group_with_a_shutdown_line_has_no_readable_shutdown_line(form):
    family = bgp.configuration_family('ios-01', ios_bgp.parse_config(group_config(IOS, GROUP_SHUTDOWN[form])))
    (record,) = family.records
    assert record.unreadable == frozenset({'shutdown_line'})
    assert 'shutdown_line' not in record.values
    assert record.reason_for('shutdown_line') == 'field_unreadable'
    assert record.text_for('shutdown_line') == INHERITED


@pytest.mark.parametrize(('own', 'line'), [('shutdown graceful 300', 'graceful'), ('shutdown', 'plain')])
def test_a_member_with_its_own_shutdown_line_keeps_that_line(own, line):
    # Its own line is evidence by itself: the neighbor holds a shutdown line, whatever its group adds.
    family = bgp.configuration_family('ios-01', ios_bgp.parse_config(
        group_config(IOS, 'shutdown graceful 600', own_line=own)))
    (record,) = family.records
    assert record.unreadable == frozenset() and record.values['shutdown_line'] == line


def test_a_member_of_a_group_without_a_shutdown_line_reads_none():
    family = bgp.configuration_family('ios-01', ios_bgp.parse_config(group_config(IOS, None)))
    (record,) = family.records
    assert record.unreadable == frozenset() and record.values['shutdown_line'] == 'none'


def test_a_membership_printed_in_a_family_also_counts():
    # SYNTHETIC: IOS can assign a member inside an address family; the group's line may reach it too.
    raw = group_config(IOS, 'shutdown').replace(
        ' neighbor 10.0.0.2 peer-group PG\n', ' address-family ipv6\n  neighbor 2001:db8::2 peer-group PG\n')
    value = ios_bgp.parse_config(raw)
    assert value['vrfs']['default']['neighbors']['2001:db8::2']['peer_group_shutdown'] is True


# SYNTHETIC lines, the shape of a fault found by reading the parser. A neighbor's own shutdown line
# printed inside an address family. The installed cisco.ios 11.4.2 bgp_address_family template
# writes `neighbor X shutdown graceful N` there. converg does not know how IOS applies a family
# line to the session, so the projection keeps that the neighbor holds one, and the neighbor's
# shutdown line is unreadable. A positive line never reads as no line.
FAMILY_SHUTDOWN = ('neighbor 10.0.0.2 holds a shutdown line inside an address family in the running '
                   'configuration; converg does not yet know how IOS applies it to the session')
REVIEW_FAMILY = ('router bgp 65001\n neighbor 10.0.0.2 remote-as 65002\n address-family ipv4\n'
                 '  neighbor 10.0.0.2 activate\n  neighbor 10.0.0.2 shutdown graceful 600\n exit-address-family\n')
FAMILY_FORMS = {
    'graceful-after-activate': REVIEW_FAMILY,
    'plain-after-activate': REVIEW_FAMILY.replace(' shutdown graceful 600', ' shutdown'),
    'graceful-before-activate': REVIEW_FAMILY.replace(
        '  neighbor 10.0.0.2 activate\n  neighbor 10.0.0.2 shutdown graceful 600\n',
        '  neighbor 10.0.0.2 shutdown graceful 600\n  neighbor 10.0.0.2 activate\n'),
    'another-family': REVIEW_FAMILY.replace(
        '  neighbor 10.0.0.2 shutdown graceful 600\n exit-address-family\n',
        ' exit-address-family\n address-family ipv4 multicast\n  neighbor 10.0.0.2 shutdown graceful 600\n'
        ' exit-address-family\n'),
}


@pytest.mark.parametrize('case', sorted(FAMILY_FORMS))
def test_a_shutdown_line_inside_an_address_family_is_kept_and_unreadable(case):
    value = ios_bgp.parse_config(FAMILY_FORMS[case])
    bgp.validate_config(value)
    data = value['vrfs']['default']['neighbors']['10.0.0.2']
    assert data['family_shutdown'] is True
    assert data['shutdown'] is False and 'shutdown_graceful' not in data
    (record,) = bgp.configuration_family('ios-01', value).records
    assert record.unreadable == frozenset({'shutdown_line'})
    assert 'shutdown_line' not in record.values
    assert record.reason_for('shutdown_line') == 'field_unreadable'
    assert record.text_for('shutdown_line') == FAMILY_SHUTDOWN


def test_a_family_member_with_a_family_shutdown_line_is_unreadable_too():
    raw = REVIEW_FAMILY.replace(' address-family ipv4\n', ' neighbor PG peer-group\n address-family ipv4\n'
                                '  neighbor 10.0.0.2 peer-group PG\n')
    (record,) = bgp.configuration_family('ios-01', ios_bgp.parse_config(raw)).records
    assert record.unreadable == frozenset({'shutdown_line'}) and record.text_for('shutdown_line') == FAMILY_SHUTDOWN
    # The group holds a line too: both reasons are given.
    raw = raw.replace(' neighbor PG peer-group\n', ' neighbor PG peer-group\n neighbor PG shutdown\n')
    (record,) = bgp.configuration_family('ios-01', ios_bgp.parse_config(raw)).records
    assert record.text_for('shutdown_line') == FAMILY_SHUTDOWN + '; ' + INHERITED


@pytest.mark.parametrize(('own', 'line'), [('shutdown graceful 300', 'graceful'), ('shutdown', 'plain')])
def test_a_neighbor_with_its_own_process_line_keeps_that_line_beside_a_family_line(own, line):
    raw = REVIEW_FAMILY.replace(' address-family ipv4\n', f' neighbor 10.0.0.2 {own}\n address-family ipv4\n')
    (record,) = bgp.configuration_family('ios-01', ios_bgp.parse_config(raw)).records
    assert record.unreadable == frozenset() and record.values['shutdown_line'] == line


@pytest.mark.parametrize('case', ['negated', 'vrf-family'])
def test_a_negated_family_line_or_a_vrf_family_line_changes_nothing(case):
    raw = {'negated': REVIEW_FAMILY.replace('  neighbor 10.0.0.2 shutdown graceful 600\n',
                                            '  no neighbor 10.0.0.2 shutdown\n'),
           'vrf-family': REVIEW_FAMILY.replace('  neighbor 10.0.0.2 shutdown graceful 600\n', '') + (
               ' address-family ipv4 vrf RED\n  neighbor 10.0.0.2 remote-as 65002\n'
               '  neighbor 10.0.0.2 activate\n  neighbor 10.0.0.2 shutdown graceful 600\n exit-address-family\n')}[case]
    value = ios_bgp.parse_config(raw)
    assert value['vrfs']['default']['neighbors'] == {'10.0.0.2': neighbor(65002, on=(V4,))}
    (record,) = bgp.configuration_family('ios-01', value).records
    assert record.unreadable == frozenset() and record.values['shutdown_line'] == 'none'


def test_an_eos_family_shutdown_line_is_marked_by_the_same_rule():
    raw = ('router bgp 65001\n   neighbor 10.0.0.2 remote-as 65002\n   address-family ipv4\n'
           '      neighbor 10.0.0.2 activate\n      neighbor 10.0.0.2 shutdown\n')
    assert eos_bgp.parse_config(raw)['vrfs']['default']['neighbors']['10.0.0.2']['family_shutdown'] is True


@pytest.mark.parametrize('value', [True, False])
def test_the_schema_admits_only_a_true_family_shutdown_mark(value):
    parsed = ios_bgp.parse_config(REVIEW_FAMILY)
    parsed['vrfs']['default']['neighbors']['10.0.0.2']['family_shutdown'] = value
    if value:
        bgp.validate_config(parsed)
    else:
        with pytest.raises(ValueError, match='family_shutdown'):
            bgp.validate_config(parsed)


# SYNTHETIC lines. A peer template can give a neighbor any session setting, a shutdown line among
# them, and this parser reads no template. Each template construct is refused explicitly: the read
# carries one whole-read part with fixed text, so no claim that reads the configuration can pass on
# it. Before this rule the usual footer failed the read only by chance, and the second shape below
# was read with the template skipped.
TEMPLATE_FORMS = {
    'session-footer': (' template peer-session PS\n  remote-as 65002\n  shutdown\n exit-peer-session\n !\n'
                       ' neighbor 10.0.0.2 inherit peer-session PS\n'),
    'policy-footer': (' template peer-policy PP\n  send-community\n exit-peer-policy\n !\n'
                      ' neighbor 10.0.0.2 remote-as 65002\n address-family ipv4\n'
                      '  neighbor 10.0.0.2 inherit peer-policy PP\n exit-address-family\n'),
    'exit-shape': (' template peer-session PS\n  shutdown graceful 600\n exit\n'
                   ' neighbor 10.0.0.2 inherit peer-session PS\n'),
    'inherit-session-alone': ' neighbor 10.0.0.2 remote-as 65002\n neighbor 10.0.0.2 inherit peer-session PS\n',
    'inherit-policy-alone': (' neighbor 10.0.0.2 remote-as 65002\n address-family ipv4\n'
                             '  neighbor 10.0.0.2 inherit peer-policy PP\n exit-address-family\n'),
    'group-inherits': (' neighbor PG peer-group\n neighbor PG inherit peer-session PS\n'
                       ' neighbor 10.0.0.2 peer-group PG\n'),
    'template-alone': ' template peer-session PS\n  shutdown graceful 600\n exit\n neighbor 10.0.0.2 remote-as 65002\n',
}
TEMPLATE_PART = c.Unreadable('', None, 'unplaceable_line', bgp.TEMPLATE_CONSTRUCT, bgp.TEMPLATE_CLOSES,
                             bgp.TEMPLATE_DETAIL)


@pytest.mark.parametrize('case', sorted(TEMPLATE_FORMS))
def test_a_peer_template_construct_makes_the_read_unreadable(case):
    parsed = ios_bgp.parse_config('router bgp 65001\n' + TEMPLATE_FORMS[case])
    assert isinstance(parsed, c.ParseResult)
    assert parsed.unreadable == (TEMPLATE_PART,)
    assert 'PS' not in json.dumps(parsed.value) and 'PP' not in json.dumps(parsed.value)
    family = bgp.decode('ios-01', {bgp.CONFIG_READ: parsed.value}, bgp.CELL,
                        unreadable={bgp.CONFIG_READ: parsed.unreadable})
    assert not family.enumerated and family.records == ()
    assert family.context.unreadable == frozenset({'*'})


def test_a_template_construct_beside_an_unkeyed_neighbor_gives_both_parts():
    parsed = ios_bgp.parse_config('router bgp 65001\n' + TEMPLATE_FORMS['exit-shape']
                                  + ' neighbor 10.0.0.0/24 remote-as 1\n')
    assert set(parsed.unreadable) == {TEMPLATE_PART, c.Unreadable('', None, 'unplaceable_line',
                                                                  bgp.UNMODELLED_NEIGHBOR, bgp.CONFIG_CLOSES)}


def test_an_eos_template_construct_is_refused_by_the_same_rule():
    parsed = eos_bgp.parse_config('router bgp 65001\n   neighbor 10.0.0.2 remote-as 65002\n'
                                  '   neighbor 10.0.0.2 inherit peer-session PS\n')
    assert isinstance(parsed, c.ParseResult) and parsed.unreadable == (TEMPLATE_PART,)
