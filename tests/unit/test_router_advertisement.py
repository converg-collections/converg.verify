"""The router half of the advertisement claim on EOS, from recorded router reads.

No router intent exists yet, so these tests seal the router obligation by hand, with literal
read parameters, and run it through the real observe, reconcile, artifact and enforce path. A
stand-in for the missing intent derives the same obligation at both decision boundaries.
Every device answer is a committed capture (see CAPTURE-NOTES.md). Where a test changes a
value, it identifies whether the edit is to raw JSON or the parsed value.
"""
import hashlib
import json
import re
from copy import deepcopy
from dataclasses import replace
from pathlib import Path

import pytest
from ansible.errors import AnsibleError
from ansible_collections.converg.verify.plugins.plugin_utils import (
    artifact,
    baseline,
    bindings,
    deciding,
    obligations,
    observing,
    packs,
    planning,
    spool,
)
from ansible_collections.converg.verify.plugins.plugin_utils import contract as c
from ansible_collections.converg.verify.plugins.plugin_utils.bindings import (
    eos_advertisement as router,
)
from ansible_collections.converg.verify.plugins.plugin_utils.bindings import eos_bgp
from ansible_collections.converg.verify.plugins.plugin_utils.categories import (
    advertisement as category,
)
from ansible_collections.converg.verify.plugins.plugin_utils.facts import FactIndex
from ansible_collections.converg.verify.plugins.plugin_utils.packs.base import PackError
from ansible_collections.converg.verify.plugins.plugin_utils.records import Obligation, ReadInstance
from test_capture import callback as capture_callback
from test_cluster_intake import send
from test_cluster_reader import kubeconfig as reader_config
from test_deciding import action, decided_run, enforce_action, seal
from test_observing import Clock
from test_parameter_reads import UNSAFE_PARAMETERS

FIXTURES = Path(__file__).parent / 'fixtures' / 'cluster' / 'router'
CLUSTER = Path(__file__).parent / 'fixtures' / 'cluster'
EOS = 'arista.eos.eos'
DEVICE = 'ocplab-eos'
PREFIX, SPEAKER = '10.128.0.0/23', '192.168.126.10'
KEY = f'{PREFIX} from {SPEAKER}'
CELL = category.CELL
ROLES = ('received', 'path', 'rib', 'summary')
READ_IDS = dict(zip(ROLES, (category.RECEIVED_READ, category.PATH_READ, category.RIB_READ, 'bgp.summary')))
# Lifecycle b has only the summary; its empty reads use the captured c1 shape.
EMPTY_FROM_C1 = {'lifecycle-b': ('path', 'received', 'rib')}
POLICY = planning.SamplingPolicy(initial_delay=0, interval=5, deadline=12, required_samples=3, read_timeout=1)
LONGER = planning.SamplingPolicy(initial_delay=0, interval=5, deadline=17, required_samples=3, read_timeout=1)


def raw(case, role):
    source = 'c1' if role in EMPTY_FROM_C1.get(case, ()) else case
    return (FIXTURES / f'{source}-{role}.json').read_text()


def fixture_files():
    return sorted(path.name for path in FIXTURES.iterdir())


def declared(role):
    return bindings.read_for(EOS, READ_IDS[role], CELL)


def parse(role, text):
    return bindings.normalize(EOS, READ_IDS[role], text, CELL)


def instances(prefix=PREFIX, speaker=SPEAKER):
    parameters = {'received': {'peer': speaker}, 'path': {'prefix': prefix}, 'rib': {}, 'summary': {}}
    return [ReadInstance.create(DEVICE, EOS, READ_IDS[role], CELL, parameters[role],
                                declared(role).command_for(parameters[role], CELL)) for role in ROLES]


def obligation(reads):
    item = Obligation('00000000000000a1', DEVICE, category.RECEIVED, KEY, {'prefix': PREFIX, 'speaker': SPEAKER},
                      required_samples=3, cell=CELL, category='advertisement', reads=tuple(r.read for r in reads))
    return replace(item, rows=category.rows_for(item))


def router_intent(monkeypatch):
    """Derive the router obligation where its intent would.

    No intent derives this claim yet. This stand-in plays the missing intent: both decision
    boundaries derive exactly the obligation these tests seal and compare the plan with it.
    """
    monkeypatch.setattr(obligations, 'derive', lambda intents: [obligation(instances())])


def plan_for(policy=POLICY, preservation=False):
    reads = instances()
    plan = planning.Plan(devices=[DEVICE], packs={DEVICE: EOS}, reads=reads, obligations=[obligation(reads)],
                         sampling_policy=policy,
                         preservation={'enabled': preservation, 'started_monotonic': 5 if preservation else None,
                                       'excluded': {}})
    plan.run_id, plan.observation_started_at = 'router-test', 10
    return plan


def observe(plan, rounds):
    """Read the device once per round; ``rounds`` names the case of each round, the last repeats."""
    roles = {read.command: role for read, role in zip(plan.reads, ROLES)}
    commands, number = [], -1

    def reader(command, timeout):
        nonlocal number
        commands.append(command)
        role = roles[command]
        if role == ROLES[0]:
            number += 1
        return raw(rounds[min(number, len(rounds) - 1)], role)

    clock = Clock()
    clock.seconds = 10
    observed, _ = observing.observe_device(
        DEVICE, packs.for_platform(EOS), [item.to_dict() for item in plan.obligations], reader,
        reads=plan.reads, policy=plan.sampling_policy, started_at=10, now=clock.now, sleep=clock.sleep,
        utcnow=lambda: '2026-10-05T21:44:00Z')
    fragment = {'device': DEVICE, 'plan_digest': plan.digest(), 'observations': [o.to_dict() for o in observed]}
    return fragment, commands


def observation(fragment, role):
    reads = {item.read: item for item in instances()}
    return next(item for item in fragment['observations'] if reads[item['read']].read_id == READ_IDS[role])


def execute(monkeypatch, tmp_path, rounds, *, plan=None, edit=None):
    """Observe, decide, write, recompute and enforce one router run."""
    router_intent(monkeypatch)
    plan = plan or plan_for()
    fragment, commands = observe(plan, rounds)
    if edit is not None:
        edit(fragment)
    sealed = json.loads(json.dumps({**plan.to_dict(), 'digest': plan.digest()}))
    decision = deciding.reconcile(sealed, [fragment])
    body, _counts = deciding.build_body_and_counts(sealed, [fragment])
    artifact.write(tmp_path / 'direct', 'router-test', decision, body, {})
    assert artifact.recomputed_result(decision, body)['status'] == decision.status
    decided_run(tmp_path, monkeypatch, sealed, [fragment])
    try:
        if decision.status == 'PASS':
            assert not action(enforce_action, monkeypatch).run().get('failed', False)
        else:
            with pytest.raises(AnsibleError):
                action(enforce_action, monkeypatch).run()
    finally:
        spool.close_run()
    return decision, fragment, commands


def records(plan, fragment):
    from ansible_collections.converg.verify.plugins.plugin_utils.records import Observation

    observed = [Observation(**item) for item in fragment['observations']]
    history = FactIndex(plan.reads, observed, plan.obligations).history(plan.obligations[0])
    return history


# ---- 1. Parsers ----

def test_every_router_fixture_matches_the_sha_256_its_notes_state():
    notes = (FIXTURES.parent.parent / 'CAPTURE-NOTES.md').read_text()
    section = notes[notes.index('## OpenShift provider router reads, ocplab-eos'):]
    rows = re.findall(r'^\| `([^`]+\.json)` \| [^|]+ \| `([0-9a-f]{64})` \|', section, flags=re.MULTILINE)
    assert sorted(name for name, _ in rows) == fixture_files()
    for name, digest in rows:
        assert hashlib.sha256((FIXTURES / name).read_bytes()).hexdigest() == digest, name


@pytest.mark.parametrize('name', fixture_files())
def test_every_router_fixture_parses_to_its_typed_projection(name):
    role = name.rsplit('-', 1)[1].removesuffix('.json')
    result = parse(role, (FIXTURES / name).read_text())
    value = getattr(result, 'value', result)
    declared(role).schema(value)
    assert not getattr(result, 'unreadable', ())
    if role in {'received', 'path'}:
        assert set(value) == {'paths'} and set(value['paths']) <= {PREFIX}
        for path in value['paths'].get(PREFIX, []):
            assert path['peer'] == SPEAKER and path['next_hop'] == SPEAKER
            # The received-routes origin code is dropped; the path table prints none.
            assert path['as_path'] == [64513]
    if role == 'rib':
        assert value['routing_disabled'] is False and set(value['routes']) <= {PREFIX}


def test_router_projections_match_the_recorded_cases():
    assert parse('path', raw('baseline', 'path'))['paths'][PREFIX] == [
        {'peer': SPEAKER, 'valid': True, 'active': True, 'next_hop': SPEAKER, 'as_path': [64513],
         'timestamp': json.loads(raw('baseline', 'path'))['vrfs']['default']['bgpRouteEntries'][PREFIX]
         ['bgpRoutePaths'][0]['timestamp']}]
    assert parse('received', raw('c2', 'received'))['paths'][PREFIX] == [
        {'peer': SPEAKER, 'valid': False, 'active': False, 'next_hop': SPEAKER, 'as_path': [64513]}]
    assert parse('path', raw('c8', 'path'))['paths'][PREFIX][0]['timestamp'] == 1791237827
    for case in ('c9', 'c10'):
        assert parse('path', raw(case, 'path'))['paths'][PREFIX][0]['timestamp'] == 1791237945
    assert parse('rib', raw('baseline', 'rib'))['routes'] == {PREFIX: {
        'route_type': 'eBGP', 'next_hops': [SPEAKER], 'kernel_programmed': True, 'hardware_programmed': True}}
    assert parse('rib', raw('c8', 'rib'))['routes'] == {}
    assert parse('path', raw('r4-detail-4', 'path'))['paths'][PREFIX][0]['timestamp'] == 1793207343
    assert parse('summary', raw('r4-detail-3', 'summary'))['neighbors'][SPEAKER]['state'] == 'Idle (Admin)'
    assert parse('summary', raw('r4-detail-1', 'summary'))['neighbors'][SPEAKER]['state'] == 'Established'
    assert parse('summary', raw('r4-detail-4', 'summary'))['neighbors'][SPEAKER]['prefixes'] == 1


def _edited(role, change):
    """A recorded answer with one edit, to show what the parser refuses."""
    data = json.loads(raw('baseline', role))
    change(data['vrfs']['default'])
    return json.dumps(data)


def _first_path(section):
    return section['bgpRouteEntries'][PREFIX]['bgpRoutePaths'][0]


@pytest.mark.parametrize('role,change', [
    ('path', lambda s: _first_path(s)['routeType'].update(valid='true')),
    ('path', lambda s: _first_path(s)['routeType'].update(active=1)),
    ('path', lambda s: _first_path(s).update(timestamp='1791237945')),
    ('path', lambda s: _first_path(s)['peerEntry'].update(peerAddr='node')),
    ('received', lambda s: _first_path(s).update(nextHop=None)),
    ('received', lambda s: _first_path(s)['asPathEntry'].update(asPath=64513)),
    ('rib', lambda s: s['routes'][PREFIX].update(kernelProgrammed='yes')),
    ('rib', lambda s: s['routes'][PREFIX]['vias'][0].update(nexthopAddr='Ethernet1')),
    ('rib', lambda s: s['routes'][PREFIX].update(routeType='e BGP; reload')),
    ('rib', lambda s: s.update(routingDisabled=None)),
])
def test_wrong_types_are_refused_at_parse(role, change):
    with pytest.raises(PackError):
        parse(role, _edited(role, change))


@pytest.mark.parametrize('role', ['received', 'path', 'rib'])
@pytest.mark.parametrize('edit', ['extra', 'type'])
def test_schema_is_closed(role, edit):
    value = deepcopy(dict(parse(role, raw('baseline', role)).value))
    if role == 'rib':
        target = value['routes'][PREFIX]
        target.update(extra='text') if edit == 'extra' else target.update(next_hops='192.168.126.10')
    else:
        target = value['paths'][PREFIX][0]
        target.update(extra='text') if edit == 'extra' else target.update(valid='true')
    with pytest.raises(ValueError):
        declared(role).schema(value)
    value = deepcopy(dict(parse(role, raw('baseline', role)).value))
    value['extra'] = 'text'
    with pytest.raises(ValueError):
        declared(role).schema(value)


@pytest.mark.parametrize('role', ['received', 'path', 'rib'])
def test_stored_value_with_an_extra_field_is_refused_at_replay(monkeypatch, tmp_path, role):
    router_intent(monkeypatch)
    plan = plan_for()
    fragment, _ = observe(plan, ['baseline'])
    for item in observation(fragment, role)['rounds']:
        target = item['value']['routes'][PREFIX] if role == 'rib' else item['value']['paths'][PREFIX][0]
        target['extra'] = 'stored text'
    sealed = json.loads(json.dumps({**plan.to_dict(), 'digest': plan.digest()}))
    decision = deciding.reconcile(sealed, [fragment])
    body, _counts = deciding.build_body_and_counts(sealed, [fragment])
    with pytest.raises(artifact.ArtifactError, match='invalid fields'):
        artifact.write(tmp_path, 'router-test', decision, body, {})


@pytest.mark.parametrize('role', ['received', 'path', 'rib'])
def test_no_vrf_section_is_the_whole_cell_part(role):
    text = json.dumps({**json.loads(raw('baseline', role)), 'vrfs': {}})
    result = parse(role, text)
    [part] = result.unreadable
    assert (part.key, part.fields, part.reason) == ('', None, 'cell_not_readable')
    assert 'no VRF section' in part.text


@pytest.mark.parametrize('role', ['received', 'path', 'rib'])
@pytest.mark.parametrize('vrfs', [
    lambda d: {**d, 'CV_A': d['default']},
    lambda d: {'CV_A': d['default']},
])
def test_any_other_vrf_set_is_refused(role, vrfs):
    data = json.loads(raw('baseline', role))
    data['vrfs'] = vrfs(data['vrfs'])
    with pytest.raises(PackError, match='exactly the default VRF'):
        parse(role, json.dumps(data))


@pytest.mark.parametrize('printed', ['64513 {64600,64601}', '(64512 64513)', '64513 x', '99999999999'])
def test_an_as_token_that_is_not_a_number_is_an_unknown_word_part(printed):
    def change(section):
        _first_path(section)['asPathEntry']['asPath'] = printed
    result = parse('path', _edited('path', change))
    [part] = result.unreadable
    assert (part.key, part.fields, part.reason) == (PREFIX, frozenset({'as_path'}), 'unknown_word')
    path = result.value['paths'][PREFIX][0]
    assert path['as_path'] is None and path['valid'] is True and path['peer'] == SPEAKER
    declared('path').schema(result.value)


def test_origin_code_is_dropped_only_when_it_matches_the_origin():
    def change(section):
        _first_path(section)['routeType']['origin'] = 'Egp'
    result = parse('received', _edited('received', change))
    assert result.value['paths'][PREFIX][0]['as_path'] is None and result.unreadable[0].reason == 'unknown_word'


@pytest.mark.parametrize('role', ['received', 'path', 'rib'])
@pytest.mark.parametrize('key', ['10.128.0.1/23', '10.128.0.0', 'default', '10.128.0.0/33'])
def test_prefix_key_outside_the_domain_is_refused(role, key):
    def change(section):
        entries = section['routes' if role == 'rib' else 'bgpRouteEntries']
        entries[key] = entries.pop(PREFIX)
    with pytest.raises(PackError, match='canonical IPv4 prefix'):
        parse(role, _edited(role, change))


@pytest.mark.parametrize('role', ['received', 'path', 'rib'])
def test_duplicate_json_keys_are_refused(role):
    line = '"routingDisabled": false,' if role == 'rib' else '"vrf": "default",'
    text = raw('baseline', role).replace(line, line + ' ' + line, 1)
    assert text != raw('baseline', role)
    with pytest.raises(PackError, match='duplicate JSON key'):
        parse(role, text)


# ---- 2. Verdicts through the real path ----

VERDICTS = [
    ('baseline', 'PASS', [], ()),
    ('r4-detail-0', 'PASS', [], ()),
    ('r4-detail-2', 'PASS', [], ()),
    ('r4-detail-4', 'PASS', [], ()),
    # The refusal leads; the installed row also reaches the deadline.
    ('c2', 'FAIL', ['STATE_MISMATCH', 'CONVERGENCE_TIMEOUT'], ('STATE_MISMATCH: ', '"received_rejected"')),
    ('c8', 'FAIL', ['STATE_MISMATCH', 'CONVERGENCE_TIMEOUT'], ('STATE_MISMATCH: ', '"rib_not_bgp"')),
    ('c3', 'FAIL', ['CONVERGENCE_TIMEOUT'], ('not Established', 'session_state: "Idle"')),
    ('c4', 'FAIL', ['CONVERGENCE_TIMEOUT'], ('not Established', 'session_state: "Idle"')),
    ('c1', 'FAIL', ['CONVERGENCE_TIMEOUT'], ('not installed',)),
    ('c5', 'FAIL', ['CONVERGENCE_TIMEOUT'], ('not installed',)),
    ('c6', 'FAIL', ['CONVERGENCE_TIMEOUT'], ('not installed',)),
    ('c7', 'FAIL', ['CONVERGENCE_TIMEOUT'], ('not installed',)),
    ('lifecycle-b', 'FAIL', ['CONVERGENCE_TIMEOUT'], ('session_state: "Idle (Admin)"',)),
    ('r4-detail-1', 'FAIL', ['CONVERGENCE_TIMEOUT'], ('not installed',)),
    ('r4-detail-3', 'FAIL', ['CONVERGENCE_TIMEOUT'], ('session_state: "Idle (Admin)"',)),
    ('c9', 'PASS', [], ()),
    ('c10', 'PASS', [], ()),
]


@pytest.mark.parametrize('case,status,codes,words', VERDICTS, ids=[row[0] for row in VERDICTS])
def test_recorded_router_cases(monkeypatch, tmp_path, case, status, codes, words):
    decision, fragment, commands = execute(monkeypatch, tmp_path, [case])
    assert decision.status == status, decision.summary
    assert list(decision.codes) == codes, decision.summary
    for word in words:
        assert word in decision.summary, decision.summary
    assert commands[:4] == [read.command for read in instances()]
    assert commands[:4] == [f'show ip bgp neighbors {SPEAKER} received-routes | json', f'show ip bgp {PREFIX} | json',
                            'show ip route bgp detail | json', 'show ip bgp summary vrf default | json']
    [entry, *_] = records(plan_for(), fragment)
    assert entry.error is None, entry.error
    [record] = entry.family.records
    assert record.subject.key == KEY and record.values['record_kind'] == 'receipt'
    if case in {'c1', 'c5', 'c6', 'c7', 'r4-detail-1'}:
        assert record.values['session_state'] == 'Established'
        assert record.values['installed'] is False and record.values['contradiction'] is None
    if case.startswith('r4-detail-'):
        assert record.values['installed'] is (status == 'PASS')
        expected_routes = {PREFIX: {'route_type': 'eBGP', 'next_hops': [SPEAKER],
                                    'kernel_programmed': True, 'hardware_programmed': True}} if status == 'PASS' else {}
        assert observation(fragment, 'rib')['rounds'][0]['value'] == {'routing_disabled': False, 'routes': expected_routes}
    if case in {'c3', 'c4'}:
        assert record.values['session_state'] == 'Idle' and record.values['installed'] is False


def test_lifecycle_b_reads_the_second_peer_without_judging_it(monkeypatch, tmp_path):
    _decision, fragment, _ = execute(monkeypatch, tmp_path, ['lifecycle-b'])
    summary = observation(fragment, 'summary')['rounds'][0]['value']
    assert summary['neighbors']['10.255.93.3']['state'] == 'Idle'
    assert summary['neighbors'][SPEAKER]['state'] == 'Idle (Admin)'
    [record] = records(plan_for(), fragment)[0].family.records
    assert record.values['session_state'] == 'Idle (Admin)' and record.values['remote_as'] == 64513


@pytest.mark.parametrize('case,stamp', [('c9', 1791237945), ('c10', 1791237945)])
def test_path_timestamp_is_recorded_and_never_a_row(monkeypatch, tmp_path, case, stamp):
    decision, fragment, _ = execute(monkeypatch, tmp_path, [case])
    assert decision.status == 'PASS', decision.summary
    assert all(item['value']['paths'][PREFIX][0]['timestamp'] == stamp
               for item in observation(fragment, 'path')['rounds'])
    [record] = records(plan_for(), fragment)[-1].family.records
    assert record.values['path_timestamp'] == stamp and record.values['installed'] is True
    assert 'path_timestamp' not in {row.field for row in plan_for().obligations[0].rows}


def test_one_round_without_the_prefix_then_three_with_it_passes(monkeypatch, tmp_path):
    decision, fragment, _ = execute(monkeypatch, tmp_path, ['c1', 'baseline'], plan=plan_for(LONGER))
    assert decision.status == 'PASS', decision.summary
    assert len(observation(fragment, 'path')['rounds']) == 4


def test_three_rounds_without_the_prefix_then_the_deadline_fails(monkeypatch, tmp_path):
    decision, fragment, _ = execute(monkeypatch, tmp_path, ['c1'])
    assert decision.status == 'FAIL' and list(decision.codes) == ['CONVERGENCE_TIMEOUT'], decision.summary
    assert len(observation(fragment, 'path')['rounds']) == 3


def _edit_values(role, change):
    def edit(fragment):
        for item in observation(fragment, role)['rounds']:
            change(item['value'])
    return edit


def test_as_path_that_is_not_the_configured_as_is_refused(monkeypatch, tmp_path):
    """Parsed-value edit: the path's AS is changed to one the router does not configure for the speaker."""
    edit = _edit_values('path', lambda value: value['paths'][PREFIX][0].update(as_path=[64599]))
    decision, fragment, _ = execute(monkeypatch, tmp_path, ['baseline'], edit=edit)
    assert decision.status == 'FAIL' and list(decision.codes) == ['STATE_MISMATCH', 'CONVERGENCE_TIMEOUT'], decision.summary
    assert '"as_path_differs"' in decision.summary
    [record] = records(plan_for(), fragment)[0].family.records
    assert record.values['installed'] is False and list(record.values['as_path']) == [64599]


def test_rib_entry_via_another_next_hop_is_refused(monkeypatch, tmp_path):
    """Parsed-value edit; no lab case has the RIB entry via another next hop."""
    edit = _edit_values('rib', lambda value: value['routes'][PREFIX].update(next_hops=['192.168.126.11']))
    decision, fragment, _ = execute(monkeypatch, tmp_path, ['baseline'], edit=edit)
    assert decision.status == 'FAIL' and list(decision.codes) == ['STATE_MISMATCH', 'CONVERGENCE_TIMEOUT'], decision.summary
    assert '"rib_other_nexthop"' in decision.summary
    [record] = records(plan_for(), fragment)[0].family.records
    assert record.values['installed'] is False and list(record.values['rib_next_hops']) == ['192.168.126.11']


# ---- 3. Planted parameters ----

PLANTED = [*UNSAFE_PARAMETERS, '10.128.0.0/23 | bash', '192.168.126.10;reload', 'all']


@pytest.mark.parametrize('role,name,value', [
    *(('received', 'peer', value) for value in PLANTED),
    # 10.128.0.0 is an address, so only the prefix parameter refuses it.
    *(('path', 'prefix', value) for value in [*PLANTED, '10.128.0.0'])])
def test_planted_parameter_never_builds_a_command(role, name, value):
    read = declared(role)
    with pytest.raises(ValueError, match='outside its declared domain'):
        read.command_for({name: value}, CELL)
    request = ReadInstance.create(DEVICE, EOS, read.read_id, CELL, {name: value}, read.command.replace('{' + name + '}', value))
    calls = []
    clock = Clock()
    acquired, error = observing._read_once(packs.for_platform(EOS), [request], lambda *args: calls.append(args), 10, 100,
                                           clock.now, lambda: '2026-10-05T21:44:00Z', 0)
    assert not acquired and error and not calls
    with pytest.raises(artifact.ArtifactError):
        artifact._validate_read(json.loads(json.dumps(request.to_dict())), 0)


def test_each_domain_refuses_the_other_form():
    assert declared('received').domains['peer'](SPEAKER) and not declared('received').domains['peer'](PREFIX)
    assert declared('path').domains['prefix'](PREFIX) and not declared('path').domains['prefix'](SPEAKER)
    assert declared('received').command_for({'peer': SPEAKER}, CELL) == (
        'show ip bgp neighbors 192.168.126.10 received-routes | json')
    assert declared('path').command_for({'prefix': PREFIX}, CELL) == 'show ip bgp 10.128.0.0/23 | json'
    assert declared('rib').parameters == () and declared('summary') is eos_bgp.READS[0]


# ---- 4. Integrity: an answer about another peer or prefix ----

@pytest.mark.parametrize('role,change', [
    ('received', lambda value: value['paths'][PREFIX][0].update(peer='192.168.126.11')),
    ('path', lambda value: value['paths'].update({'10.128.2.0/23': value['paths'][PREFIX]})),
], ids=['received', 'path'])
def test_answer_about_another_peer_or_prefix_never_passes(monkeypatch, tmp_path, role, change):
    """Parsed-value edit: the stored answer names a peer or prefix the sealed command did not ask for."""
    decision, fragment, _ = execute(monkeypatch, tmp_path, ['baseline'], edit=_edit_values(role, change))
    assert decision.status == 'FAIL' and list(decision.codes) == ['INTEGRITY_FAILED'], decision.summary
    entry = records(plan_for(), fragment)[0]
    assert entry.family is None and 'other than the one it was sealed for' in str(entry.error)


def test_an_obligation_changed_after_sealing_never_passes(monkeypatch, tmp_path):
    """The sealed claim names another speaker; its rows match it and the digest is resealed."""
    router_intent(monkeypatch)
    plan = plan_for()
    fragment, _ = observe(plan, ['baseline'])
    untampered = deciding.reconcile(json.loads(json.dumps({**plan.to_dict(), 'digest': plan.digest()})), [fragment])
    assert untampered.status == 'PASS', untampered.summary
    changed = replace(plan.obligations[0], peer=f'{PREFIX} from 192.168.126.11',
                      expected={'prefix': PREFIX, 'speaker': '192.168.126.11'})
    stored = {**plan.to_dict(), 'obligations': [replace(changed, rows=category.rows_for(changed)).to_dict()]}
    sealed = seal(json.loads(json.dumps(stored)))
    fragment = {**fragment, 'plan_digest': sealed['digest']}
    decision = deciding.reconcile(sealed, [fragment])
    assert decision.status == 'FAIL' and decision.codes[0] == 'INTEGRITY_FAILED', decision.summary
    detail = ('the sealed obligations differ from their intents: '
              'obligation 00000000000000a1 is changed from the one the sealed intents derive')
    assert ('INTEGRITY_FAILED', detail) in decision.problems
    body, _counts = deciding.build_body_and_counts(sealed, [fragment])
    recomputed = artifact.recomputed_result(untampered, body)
    assert recomputed['status'] == 'FAIL' and recomputed['failure_codes'][0] == 'INTEGRITY_FAILED'
    assert '192.168.126.11' not in recomputed['summary']
    with pytest.raises(artifact.ArtifactError, match='does not report'):
        artifact.write(tmp_path / 'untampered', 'router-test', untampered, body, {})
    artifact.write(tmp_path / 'tampered', 'router-test', decision, body, {})


def test_unreadable_as_path_leaves_receipt_unjudged(monkeypatch, tmp_path):
    """Parsed-value edit with the part the parser emits for an AS set."""
    part = c.Unreadable(PREFIX, frozenset({'as_path'}), 'unknown_word', router.UNREADABLE_AS_PATH, router.AS_PATH_CLOSES)

    def edit(fragment):
        for item in observation(fragment, 'path')['rounds']:
            item['value']['paths'][PREFIX][0]['as_path'] = None
            item['parts'] = [{'key': part.key, 'fields': sorted(part.fields), 'reason': part.reason, 'text': part.text,
                              'closes': part.closes, 'detail': ''}]
    decision, fragment, _ = execute(monkeypatch, tmp_path, ['baseline'], edit=edit)
    assert decision.status != 'PASS', decision.summary
    [record] = records(plan_for(), fragment)[0].family.records
    assert {'as_path', 'installed', 'contradiction'} <= record.unreadable
    assert record.reason_for('installed') == 'unknown_word'


def test_rib_with_no_vrf_section_leaves_the_cell_unread(monkeypatch, tmp_path):
    """Parsed-value edit: the stored RIB answer is the whole-cell part the parser emits for `{"vrfs": {}}`."""
    def edit(fragment):
        for item in observation(fragment, 'rib')['rounds']:
            item['value'] = {'routing_disabled': None, 'routes': {}}
            item['parts'] = [{'key': '', 'fields': None, 'reason': 'cell_not_readable', 'text': router.EMPTY_VRF,
                              'closes': router.VRF_CLOSES, 'detail': ''}]
    decision, fragment, _ = execute(monkeypatch, tmp_path, ['baseline'], edit=edit)
    assert decision.status == 'FAIL' and list(decision.codes) == ['EVIDENCE_UNAVAILABLE'], decision.summary
    assert 'cell_not_readable' in decision.summary
    entry = records(plan_for(), fragment)[0]
    assert not entry.family.enumerated and not entry.family.records


# ---- 6. Preservation ----

def test_router_records_are_never_survivors(monkeypatch, tmp_path):
    plan = plan_for(preservation=True)
    decision, fragment, _ = execute(monkeypatch, tmp_path, ['baseline'], plan=plan)
    assert decision.status == 'PASS', decision.summary
    report = decision.preservation
    assert any(cell['device'] == DEVICE for cell in report['cells']), report
    assert not [item for item in report['findings'] if item['device'] == DEVICE], report['findings']
    [record] = records(plan, fragment)[0].family.records
    assert record.values['record_kind'] == 'receipt'


# ---- 7 and 8. Nothing derives the router obligation, and the baseline reads the RIB once ----

@pytest.fixture
def callback(tmp_path, monkeypatch):
    yield from capture_callback.__wrapped__(tmp_path, monkeypatch)


@pytest.fixture
def kubeconfig(tmp_path):
    return reader_config.__wrapped__(tmp_path)


@pytest.mark.parametrize('filename', ['intake-01-k8s-definition.json', 'intake-02-other-methods.json'])
def test_recorded_intake_derives_no_router_obligation(callback, kubeconfig, filename):
    # The recorded tasks name the recording host's kubeconfig; it is dropped so each task targets
    # the observation endpoint, as test_cluster_intake.recorded_plan does.
    for record in json.loads((CLUSTER / filename).read_text()):
        for args in (record['args'], (record['payload'].get('invocation') or {}).get('module_args') or {}):
            args.pop('kubeconfig', None)
        send(callback, record)
    tasks = spool.read_tasks(spool.current_run())
    hostvars = {'sno': {'converg_platform': 'openshift', **kubeconfig}, DEVICE: {'ansible_network_os': EOS}}
    plan = planning.build_plan(tasks, hostvars, preservation_enabled=False)
    assert plan.intents
    assert not any(item.kind == category.RECEIVED for item in plan.obligations)
    assert not any(item.kind == category.RECEIVED for item in category.omega(plan.intents))
    assert not any(read.read_id in category.ROUTER_READS[:3] or read.device == DEVICE for read in plan.reads)


def test_baseline_reads_the_rib_once_and_no_parameterised_router_read():
    found = [read.read_id for read in baseline.read_set('eos-01', EOS)]
    assert found.count(category.RIB_READ) == 1
    assert category.RECEIVED_READ not in found and category.PATH_READ not in found


@pytest.mark.parametrize('kernel,hardware', [(True, True), (False, True), (True, False), (False, False)],
                         ids=['unaltered', 'kernel-false', 'hardware-false', 'both-false'])
def test_recovery_requires_forwarding(monkeypatch, tmp_path, kernel, hardware):
    """The negative cases change only raw JSON flags, not the captured files."""
    original_raw = raw

    def answer(case, role):
        text = original_raw(case, role)
        if role != 'rib' or (kernel and hardware):
            return text
        data = json.loads(text)
        data['vrfs']['default']['routes'][PREFIX].update(kernelProgrammed=kernel, hardwareProgrammed=hardware)
        return json.dumps(data)

    monkeypatch.setitem(globals(), 'raw', answer)
    decision, fragment, _ = execute(monkeypatch, tmp_path, ['r4-detail-4'])
    route = observation(fragment, 'rib')['rounds'][0]['value']['routes'][PREFIX]
    assert route == {'route_type': 'eBGP', 'next_hops': [SPEAKER],
                     'kernel_programmed': kernel, 'hardware_programmed': hardware}
    record = records(plan_for(), fragment)[0].family.records[0]
    assert record.values['installed'] is (kernel and hardware)
    if kernel and hardware:
        assert record.values['contradiction'] is None
        assert decision.status == 'PASS' and not decision.codes
    else:
        assert record.values['contradiction'] == 'rib_not_programmed'
        assert decision.status == 'FAIL'
        assert list(decision.codes) == ['STATE_MISMATCH', 'CONVERGENCE_TIMEOUT']
        assert 'rib_not_programmed' in decision.summary
        assert 'the route is in the routing table but not programmed for forwarding' in decision.summary


def test_after_delete_rib_is_observed(monkeypatch, tmp_path):
    decision, fragment, _ = execute(monkeypatch, tmp_path, ['r4-detail-1'])
    assert decision.status == 'FAIL' and list(decision.codes) == ['CONVERGENCE_TIMEOUT']
    assert observation(fragment, 'rib')['rounds'][0]['value']['routes'] == {}
    record = records(plan_for(), fragment)[0].family.records[0]
    assert record.values['rib_type'] is None and record.values['rib_next_hops'] == ()
    assert record.values['installed'] is False and record.values['contradiction'] is None
