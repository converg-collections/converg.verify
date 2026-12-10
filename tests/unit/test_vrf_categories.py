"""VRF claims through registered intake, observe, publish and enforce."""
from copy import deepcopy
from pathlib import Path
from time import monotonic
from types import SimpleNamespace

import pytest
from ansible.errors import AnsibleError
from ansible_collections.converg.verify.plugins.action import decide as decide_action
from ansible_collections.converg.verify.plugins.action import observe as observe_action
from ansible_collections.converg.verify.plugins.plugin_utils import (
    adapters,
    bindings,
    categories,
    deciding,
    observing,
    planning,
    proof,
    spool,
)
from ansible_collections.converg.verify.plugins.plugin_utils import contract as c
from support.ledger import anchor_run
from test_deciding import action, enforce_action
from test_seal_logic import HOSTVARS

FIXTURES = Path(__file__).parent / 'fixtures'
OLD = FIXTURES / 'vrf-captures-2026-09-28'
NEW = FIXTURES / 'vrf-captures-2026-10-07'
IOS_TABLE = 'LI1__ios__018__LI1-02-show-vrf-detail.txt'
EOS_TABLE = 'LE1__eos__059__LE1-01-show-vrf-json.txt'
IOS_IP = 'LI4__ios__018__LI4-a-16-show-ip-interface.txt'
EOS_IP = 'LE1__eos__072__LE1-14-show-ip-interface-json.txt'
IOS_IP6 = 'LI4__ios__019__LI4-a-17-show-ipv6-interface.txt'
IOS_CONNECTED = 'LI1__ios__024__LI1-08-show-ip-route-vrf-cv-a-connected.txt'
IOS_CONNECTED6 = 'ios-pre__ios__014__LI0-11-show-ipv6-route-vrf-cv-a-connected.txt'
EOS_CONNECTED = 'LE1__eos__064__LE1-06-show-ip-route-vrf-cv-a-connected-json.txt'
EOS_CONNECTED6 = 'LE1__eos__073__LE1-15-show-ipv6-route-vrf-cv-a-connected-json.txt'
OBSERVE = observing.observe_device


@pytest.fixture(autouse=True)
def clean_spool():
    spool.close_run()
    spool.clear_capture_failure()
    yield
    spool.close_run()
    spool.clear_capture_failure()


def task(vendor, module, args):
    fqcn = f"{'cisco' if vendor == 'ios' else 'arista'}.{vendor}.{vendor}_{module}"
    adapter = adapters.for_action(fqcn)
    return {'sequence': 1, 'action': fqcn, 'host': vendor + '-01', 'args_available': True,
            'arg_keys': sorted(args), 'fields': adapter.extract(args),
            'start_status': 'paired', 'started_monotonic': 0, 'ended_monotonic': 1,
            'started_at': '2026-10-11T00:00:00Z', 'ended_at': '2026-10-11T00:00:01Z'}


def global_args(vendor, name='CV_A', **attributes):
    entry = {'name': name, **attributes}
    return {'config': {'vrfs': [entry]} if vendor == 'ios' else [entry], 'state': 'merged'}


def af_args(**fields):
    return {'config': [{'name': 'CV_A', 'address_families': [{'afi': 'ipv4', 'safi': 'unicast', **fields}]}], 'state': 'merged'}


def captures(vendor):
    # A named member also claims a connected route: CV_A's IPv4 table with Loopback101's
    # routes, and its IPv6 table (absent on IOS, empty on EOS).
    return {'show running-config | section ^vrf definition':
                (OLD / 'LI6__ios__003__LI6-01-show-running-config-vrf-cv-a.txt').read_text(),
            'show running-config section ^vrf instance':
                (OLD / 'LE2__eos__062__LE2-04-show-running-config-section-vrf.txt').read_text(),
            'show vrf detail': (OLD / IOS_TABLE).read_text(),
            'show vrf | json': (OLD / EOS_TABLE).read_text(),
            'show ip interface': (OLD / IOS_IP).read_text(),
            'show ip interface | json': (OLD / EOS_IP).read_text(),
            'show ipv6 interface': (OLD / IOS_IP6).read_text(),
            ('show running-config | section ^interface' if vendor == 'ios' else 'show running-config section ^interface'): (NEW / f'interfaces-{vendor}.txt').read_text(),
            'show running-config | include ^interface|ipv6 address': (NEW / 'ipv6-config-ios.txt').read_text(),
            **({'show ip route vrf CV_A connected': (OLD / IOS_CONNECTED).read_text(),
                'show ipv6 route vrf CV_A connected': (OLD / IOS_CONNECTED6).read_text()} if vendor == 'ios' else
               {'show ip route vrf CV_A connected | json': (OLD / EOS_CONNECTED).read_text(),
                'show ipv6 route vrf CV_A connected | json': (OLD / EOS_CONNECTED6).read_text()})}


def run_actions(monkeypatch, tmp_path, record, raw, *, preservation=False):
    plan = planning.build_plan([record], HOSTVARS,
        sampling_policy=planning.SamplingPolicy(initial_delay=0), preservation_enabled=preservation)
    assert not plan.problems, plan.problems
    assert plan.obligations, plan.coverage
    run = spool.open_run(base_dir=tmp_path / 'spool')
    if proof.is_migrated(record['action']):
        # Decide checks the proof against the sealed task stream, so the spool holds the
        # task the plan was built from, as a real capture does.
        spool.append_task(run, record)
    spool.seal_run(run)
    plan.run_id, plan.observation_started_at = run.token, monotonic()
    sealed = {**plan.to_dict(), 'digest': plan.digest()}
    spool.write_document(run, 'plan', sealed)
    anchor_run(run)

    class FixtureConnection:
        def __init__(self, socket_path):
            assert socket_path == 'fixture-socket'

        def get(self, *, command):
            return raw[command]

    # The member claims settle over rounds: observe on a stepped clock, not wall time.
    clock = SimpleNamespace(value=plan.observation_started_at)

    def observe(*args, **kwargs):
        return OBSERVE(*args, **kwargs, now=lambda: clock.value,
                       sleep=lambda seconds: setattr(clock, 'value', clock.value + seconds))

    monkeypatch.setattr(observing, 'observe_device', observe)
    monkeypatch.setattr(observe_action, 'Connection', FixtureConnection)
    observer = action(observe_action, monkeypatch)
    observer._task.delegate_to = record['host']
    observer._connection = SimpleNamespace(socket_path='fixture-socket')
    observer.run()
    anchor_run(run)
    fragment = spool.read_anchored(run, observing.observation_document_name(record['host']))
    result = deciding.reconcile(sealed, [fragment])
    published = action(decide_action, monkeypatch).run()
    anchor_run(run)
    if result.status == 'PASS':
        assert action(enforce_action, monkeypatch).run()['converg_status'] == 'PASS'
    else:
        with pytest.raises(AnsibleError):
            action(enforce_action, monkeypatch).run()
    return plan, fragment, result, published


@pytest.mark.parametrize('vendor,name,rd,status', [
    ('ios', 'CV_A', '65001:101', 'PASS'), ('ios', 'CV_A', '65001:999', 'FAIL'),
    ('ios', 'CV_Z', None, 'FAIL'), ('eos', 'CV_A', None, 'PASS'), ('eos', 'CV_Z', None, 'FAIL'),
])
def test_global_prototypes(monkeypatch, tmp_path, vendor, name, rd, status):
    args = global_args(vendor, name, **({'rd': rd} if rd else {}))
    _, _, result, _ = run_actions(monkeypatch, tmp_path, task(vendor, 'vrf_global', args), captures(vendor))
    assert result.status == status, result.summary
    if status == 'FAIL':
        assert 'STATE_MISMATCH' in result.codes


# A claim in another VRF reads that VRF's connected tables, and only CV_A's were captured,
# so the wrong-member cases name an interface the device holds outside CV_A instead.
@pytest.mark.parametrize('vendor,key,target,blocks,status', [
    ('ios', 'Loopback101', 'CV_A', 'interfaces-ios.txt', 'PASS'),
    ('ios', 'Loopback102', 'CV_A', 'interfaces-ios.txt', 'FAIL'),
    ('eos', 'Loopback101', 'CV_A', 'interfaces-eos.txt', 'PASS'),
    ('eos', 'Ethernet1', 'CV_A', 'default-interfaces-eos.txt', 'FAIL'),
])
def test_membership_prototypes(monkeypatch, tmp_path, vendor, key, target, blocks, status):
    args = ({'config': [{'name': key, 'vrf_name': target}], 'state': 'merged'} if vendor == 'ios' else
            {'name': target, 'interfaces': [key], 'state': 'present'})
    raw = captures(vendor)
    raw['show running-config | section ^interface' if vendor == 'ios' else
        'show running-config section ^interface'] = (NEW / blocks).read_text()
    plan, _, result, _ = run_actions(monkeypatch, tmp_path,
        task(vendor, 'vrf_interfaces' if vendor == 'ios' else 'vrf', args), raw)
    assert result.status == status, result.summary
    kinds = {item.obligation_id: item.kind for item in plan.obligations}
    failed = {kinds[item.obligation_id]: item.code for item in result.findings if item.status != 'met'}
    # The member row is a point claim; the routed row of a non-member ends at once on its vrf condition.
    assert failed == ({} if status == 'PASS' else
                      {'vrf_interface.member': 'STATE_MISMATCH', 'vrf_interface.routed': 'EVIDENCE_UNAVAILABLE'})


@pytest.mark.parametrize('afi,safi,status', [('ipv4', 'unicast', 'PASS'), ('ipv6', 'unicast', 'FAIL'),
                                            ('ipv4', 'multicast', 'FAIL'), ('ipv6', 'multicast', 'FAIL')])
def test_af_active_cells(monkeypatch, tmp_path, afi, safi, status):
    args = af_args()
    args['config'][0]['address_families'][0].update(afi=afi, safi=safi)
    _, _, result, _ = run_actions(monkeypatch, tmp_path, task('ios', 'vrf_address_family', args), captures('ios'))
    assert result.status == status, result.summary


@pytest.mark.parametrize('state,status', [('merged', 'PASS'), ('replaced', 'FAIL')])
def test_route_targets_list_expectation(monkeypatch, tmp_path, state, status):
    args = af_args(route_target={'exports': [{'rt_value': '65001:101'}]})
    args['state'] = state
    raw = captures('ios')
    raw['show vrf detail'] = (OLD / 'LI4__ios__004__LI4-a-02-show-vrf-detail.txt').read_text()
    plan, _, result, _ = run_actions(monkeypatch, tmp_path, task('ios', 'vrf_address_family', args), raw)
    targets = [item for item in plan.obligations if item.kind == 'vrf_af.route_targets']
    assert bool(targets) is (state == 'merged')
    assert all(isinstance(item.expected['rt_export'], (tuple, list)) for item in targets)
    assert result.status == status, result.summary


def test_coexisting_export_maps_and_import_limit(monkeypatch, tmp_path):
    args = af_args(import_config={'ipv4': {'unicast': {'map': 'CV_MAP2', 'limit': 1000}}},
                   export={'map': 'CV_EXP', 'ipv4': {'unicast': {'map': 'CV_EXP2', 'prefix': 1000}}})
    raw = captures('ios')
    raw['show vrf detail'] = (NEW / 'vr1-d_0.txt').read_text()
    _, _, result, _ = run_actions(monkeypatch, tmp_path, task('ios', 'vrf_address_family', args), raw)
    assert result.status == 'PASS', result.summary
    from ansible_collections.converg.verify.plugins.plugin_utils.bindings import ios_vrf
    fields = ios_vrf.parse_table_evidence(raw['show vrf detail']).value['address_families']['CV_A']['ipv4 unicast']
    assert fields['export_map'] == 'CV_EXP'
    assert fields['global_export_map'] == 'CV_EXP2'
    assert fields['import_map'] == 'CV_MAP2'
    assert fields['import_limit'] == 1000
    assert fields['export_limit'] == 1000


@pytest.mark.parametrize('vendor', ['ios', 'eos'])
def test_interface_parts_are_mapped(monkeypatch, tmp_path, vendor):
    args = {'name': 'CV_A', 'interfaces': ['Loopback101'], 'state': 'present'}
    raw = captures(vendor)
    line = ' vrf forwarding CV_A extra' if vendor == 'ios' else '   vrf CV_A extra'
    raw['show running-config | section ^interface' if vendor == 'ios' else 'show running-config section ^interface'] = 'interface Loopback101\n' + line + '\n'
    plan, fragment, result, _ = run_actions(monkeypatch, tmp_path, task(vendor, 'vrf', args), raw)
    assert result.status == 'FAIL' and 'EVIDENCE_UNAVAILABLE' in result.codes, result.summary
    # The part's own reason prints, for the member row and the routed row's vrf condition.
    assert 'Loopback101 / vrf: unreadable (unmodelled_kind)' in str(result)
    # The unreadable VRF line leaves membership, and so the member's connected route, unknown.
    kinds = {item.obligation_id: item.kind for item in plan.obligations}
    codes = {kinds[item.obligation_id]: item.code for item in result.findings
             if kinds[item.obligation_id].startswith('vrf_interface.')}
    assert codes == {'vrf_interface.member': 'EVIDENCE_UNAVAILABLE', 'vrf_interface.routed': 'EVIDENCE_UNAVAILABLE'}
    assert any(r.get('parts') for o in fragment['observations'] for r in o['rounds'])


def test_table_schema_checks_types_and_fields():
    read = bindings.read_for('cisco.ios.ios', 'vrf.table', c.Cell())
    parsed = read.parse((OLD / IOS_TABLE).read_text()).value
    read.schema(parsed)
    for field, value in [('present', 1), ('rd', []), ('members', 'Loopback101'), ('secret', 'unclaimed')]:
        damaged = deepcopy(parsed)
        damaged['vrfs']['CV_A'][field] = value
        with pytest.raises(ValueError):
            read.schema(damaged)


def test_af_reads_are_shared_objects_and_config_is_registered_once_per_cell():
    owner = bindings.get('vrf', 'cisco.ios.ios')
    consumer = bindings.get('vrf_af', 'cisco.ios.ios')
    for read in consumer.reads:
        assert any(read is other for other in owner.reads)
    config = [read for read in owner.reads if read.read_id == 'vrf.config']
    assert [read.cell for read in config] == [c.Cell(), *(read.cell for read in consumer.reads
                                                          if read.read_id == 'vrf.config')]
    assert len(config) == 5 and len({read.command for read in config}) == 1
    eos = [read for read in bindings.get('vrf', 'arista.eos.eos').reads if read.read_id == 'vrf.config']
    assert [read.cell for read in eos] == [c.Cell()]
    assert {(binding.category, binding.platform) for binding in bindings.declared()
            if any(read.read_id == 'vrf.config' for read in binding.reads)} == {
        ('vrf', 'cisco.ios.ios'), ('vrf_af', 'cisco.ios.ios'), ('vrf', 'arista.eos.eos')}
    assert categories.get('vrf').preservation.health == c.Health('present', c.Equals(True))


@pytest.mark.parametrize('stage', ['a', 'b'])
def test_svi_protocol_preservation_from_capture(monkeypatch, tmp_path, stage):
    raw = captures('eos')
    raw['show ip interface | json'] = (NEW / f'vr3-{stage}_0.txt').read_text()
    raw['show running-config section ^interface'] = (NEW / 'default-interfaces-eos.txt').read_text()
    args = {'name': 'default', 'interfaces': ['Ethernet1'], 'state': 'present'}
    _, _, result, _ = run_actions(monkeypatch, tmp_path, task('eos', 'vrf', args), raw, preservation=True)
    assert result.status == 'PASS', result.summary
    svi = next(item for item in result.preservation['findings'] if item['peer'] == 'Vlan100')
    assert svi['status'] == ('UNKNOWN' if stage == 'a' else 'HEALTHY_AT_READ')
    assert svi['evidence']['state'] == ('down' if stage == 'a' else 'up')


@pytest.mark.parametrize('file,disabled', [('vr2-a_0.txt', True), ('vr2-b40_0.txt', False)])
def test_ipv6_disabled_does_not_remove_connected_routes(file, disabled):
    from ansible_collections.converg.verify.plugins.plugin_utils.bindings import eos_vrf
    value = eos_vrf.parse_connected6((NEW / file).read_text())['CV_A']
    assert value['routing_disabled'] is disabled
    assert '2001:db8:202:1::/64' in value['routes']
    # The read is registered for the routed claim; these captures certify its route records.
    read = bindings.read_for('arista.eos.eos', 'vrf.connected6', c.Cell())
    assert read.parse((NEW / file).read_text()).value['routes']['2001:db8:202:1::/64']['interface'] == 'Loopback101'


@pytest.mark.parametrize('vendor', ['ios', 'eos'])
@pytest.mark.parametrize('damage', [False, True])
def test_vrf_shared_read_never_stores_planted_secrets(monkeypatch, tmp_path, capsys, vendor, damage):
    from test_configuration_projection import planted_fixture
    platform = 'cisco.ios.ios' if vendor == 'ios' else 'arista.eos.eos'
    key, config, tokens = planted_fixture(platform)
    raw = captures(vendor)
    command = 'show running-config | section ^interface' if vendor == 'ios' else 'show running-config section ^interface'
    config = config.replace(key, 'Loopback101').replace('BLUE', 'CV_A')
    if damage:
        config += (' ' if vendor == 'ios' else '   ') + ('vrf forwarding ' if vendor == 'ios' else 'vrf ') + ' '.join(tokens) + '\n'
    raw[command] = config
    _, _, result, published = run_actions(monkeypatch, tmp_path,
        task(vendor, 'vrf', {'name': 'CV_A', 'interfaces': ['Loopback101'], 'state': 'present'}), raw)
    assert result.status == ('FAIL' if damage else 'PASS'), result.summary
    if damage:
        assert result.codes == ['EVIDENCE_UNAVAILABLE'] and 'unreadable (unmodelled_kind)' in str(result)
    output = capsys.readouterr()
    surfaces = [str(result).encode(), str(published).encode(), output.out.encode(), output.err.encode()]
    surfaces.extend(path.read_bytes() for path in tmp_path.rglob('*') if path.is_file())
    assert all(token.encode() not in surface for token in tokens for surface in surfaces)


def test_replaced_without_rd_checks_the_empty_slot(monkeypatch, tmp_path):
    args = global_args('eos')
    args['state'] = 'replaced'
    raw = captures('eos')
    raw['show running-config section ^vrf instance'] = 'vrf instance CV_A\n'
    plan, _, result, _ = run_actions(monkeypatch, tmp_path, task('eos', 'vrf_global', args), raw)
    assert result.status == 'PASS', result.summary
    assert any(item.kind == 'vrf.rd_unset' and item.expected == {'rd': None} for item in plan.obligations)


def test_vrf_and_af_presence_have_no_endpoint_health(monkeypatch, tmp_path):
    _, _, result, _ = run_actions(monkeypatch, tmp_path,
        task('ios', 'vrf_address_family', af_args()), captures('ios'), preservation=True)
    assert result.status == 'PASS', result.summary
    assert not any(item['status'] == 'HEALTHY_AT_READ' for item in result.preservation['findings'])
    assert 'presence only' in result.preservation['scope']


@pytest.mark.parametrize('stage,fields', [
    ('a', {'import_config': {'map': 'CV_MAP'}}),
    ('b', {'import_config': {'ipv4': {'unicast': {'map': 'CV_MAP2', 'limit': 1000}}}}),
    ('c', {'import_config': {'ipv4': {'unicast': {'map': 'CV_MAP2', 'limit': 1000}}}, 'export': {'map': 'CV_EXP'}}),
])
def test_map_renderings_through_registered_path(monkeypatch, tmp_path, stage, fields):
    raw = captures('ios')
    raw['show vrf detail'] = (NEW / f'vr1-{stage}_0.txt').read_text()
    _, _, result, _ = run_actions(monkeypatch, tmp_path, task('ios', 'vrf_address_family', af_args(**fields)), raw)
    assert result.status == 'PASS', result.summary


@pytest.mark.parametrize('file,routing_ipv6,member', [
    ('vr2-a_3.txt', 'down', 'Loopback101'), ('vr2-b40_3.txt', 'up', 'Loopback101'),
    ('vr3-a_2.txt', 'up', 'Vlan100'), ('vr3-b_2.txt', 'up', 'Vlan100'),
])
def test_eos_capture_table_records_state_without_claiming_health(monkeypatch, tmp_path, file, routing_ipv6, member):
    raw = captures('eos')
    raw['show vrf | json'] = (NEW / file).read_text()
    _, fragment, result, _ = run_actions(monkeypatch, tmp_path,
        task('eos', 'vrf_global', global_args('eos')), raw, preservation=True)
    assert result.status == 'PASS', result.summary
    values = [round_['value']['vrfs']['CV_A'] for observation in fragment['observations']
              for round_ in observation['rounds'] if 'vrfs' in round_['value']]
    assert values and all(value['routing_ipv6'] == routing_ipv6 and member in value['members'] for value in values)
    assert not any(item['status'] == 'HEALTHY_AT_READ' for item in result.preservation['findings'])
