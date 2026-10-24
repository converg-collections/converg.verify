"""EOS activation read, the activated kinds, and the EOS address family adapter, on real captures."""
import json
from dataclasses import replace
from pathlib import Path

import pytest
from ansible.errors import AnsibleError
from ansible_collections.converg.verify.plugins.plugin_utils import (
    adapters,
    artifact,
    bindings,
    catalogue,
    classify,
    deciding,
    planning,
    spool,
)
from ansible_collections.converg.verify.plugins.plugin_utils import contract as c
from ansible_collections.converg.verify.plugins.plugin_utils.categories import bgp
from ansible_collections.converg.verify.plugins.plugin_utils.packs.base import PackError
from ansible_collections.converg.verify.plugins.plugin_utils.records import CapturedTask
from test_bgp_vrf import observe
from test_bgp_vrf import task as vrf_task
from test_deciding import action, decided_run, enforce_action
from test_seal_logic import HOSTVARS, bgp_task

EOS = 'arista.eos.eos'
AF = 'arista.eos.eos_bgp_address_family'
ROOT = Path(__file__).parents[2]
FIXTURES = Path(__file__).parent / 'fixtures' / 'bgp_vrf'
DEFAULT_SUMMARY = 'show ip bgp summary vrf default | json'
DEFAULT_ACTIVATION = 'show bgp summary | json'


def cell(vrf='CVAF', afi='ipv4'):
    return c.Cell.from_dict({'vrf': vrf, 'afi': afi, 'safi': 'unicast'})


def text(name):
    return (FIXTURES / name).read_text()


def parse(name, at=None):
    read = bindings.read_for(EOS, 'bgp.activation', at or cell())
    result = read.parse(text(name))
    read.schema(result.value)
    return read, result


def af_args(families, as_number='64512', state='merged'):
    """Arguments after the vendor's own argument spec, as the module receives them."""
    try:
        from ansible.module_utils.common.arg_spec import ArgumentSpecValidator
        from ansible_collections.arista.eos.plugins.module_utils.network.eos.argspec.bgp_address_family.bgp_address_family import (
            Bgp_afArgs,
        )
    except ModuleNotFoundError as error:
        pytest.skip(f'the arista.eos collection is not installed: {error}')
    payload = {'config': {'as_number': as_number, 'address_family': families}, 'state': state}
    result = ArgumentSpecValidator(Bgp_afArgs.argument_spec).validate(payload)
    assert not result.error_messages, result.error_messages
    return result.validated_parameters


def af_task(sequence, families, as_number='64512', state='merged', host='eos-01'):
    import vendor_shapes  # noqa: F401  (puts the installed vendor collections on sys.path)

    adapter = adapters.for_action(AF)
    return {'sequence': sequence, 'action': AF, 'host': host, 'args_available': True,
            'arg_keys': ['config', 'state'],
            'fields': adapter.extract(af_args(families, as_number, state)),
            'start_status': 'paired', 'started_monotonic': 0, 'ended_monotonic': 1}


def family(peer, activate, vrf=None, afi='ipv4', **extra):
    entry = {'afi': afi, 'neighbor': [{'peer': peer, 'activate': activate, **extra}]}
    if vrf is not None:
        entry['vrf'] = vrf
    return entry


def global_task(peer, remote, local='64512', sequence=1):
    return {**bgp_task(sequence, 'eos-01', peer, remote, local),
            'start_status': 'paired', 'started_monotonic': 0, 'ended_monotonic': 1}


def classified(item):
    captured = CapturedTask.from_dict(item)
    return classify.classify(captured, planning.network_hosts(HOSTVARS)), captured


def default_responses():
    return {DEFAULT_SUMMARY: text('eos_summary_default_estab.json'),
            DEFAULT_ACTIVATION: text('eos_activation_default.json')}


def decided(tasks, responses):
    plan, sealed, fragment, _observed, commands = observe(tasks, responses)
    return plan, sealed, fragment, deciding.reconcile(sealed, [fragment]), commands


def kinds(plan):
    return [(o.peer, o.kind) for o in plan.obligations]


# Parser: design 4.3 value shape on each capture.

def test_default_capture_lists_every_configured_peer_and_its_families():
    read, result = parse('eos_activation_default.json', cell('default'))
    assert read.command == DEFAULT_ACTIVATION and not read.parameters and read.enumerates
    assert result.value['vrf'] == 'default' and result.value['local_as'] == 64512
    peers = result.value['peers']
    assert {peer: sorted(data['families']) for peer, data in peers.items()} == {
        '10.255.93.3': ['ipv4_unicast'], '10.255.93.4': [], '192.168.126.10': ['ipv4_unicast']}
    assert peers['10.255.93.4'] == {'remote_as': 65094, 'session': 'Idle', 'families': {}}
    assert peers['192.168.126.10']['families']['ipv4_unicast'] == {
        'afi_safi_state': 'negotiated', 'nlris_received': 1, 'nlris_accepted': 1}
    assert not result.unreadable


def test_vrf_all_answer_is_refused_and_one_section_is_read():
    with pytest.raises(PackError, match='exactly one VRF section'):
        parse('eos_activation_vrf_all.json')
    read, result = parse('eos_activation_cvaf_noif.json')
    assert read.command.format(vrf='CVAF') == 'show bgp summary vrf CVAF | json'
    assert {peer: sorted(data['families']) for peer, data in result.value['peers'].items()} == {
        '10.255.92.2': ['ipv4_unicast'], '10.255.92.3': ['ipv4_unicast'],
        '10.255.92.4': ['ipv6_unicast'], '10.255.92.5': ['ipv4_unicast']}


@pytest.mark.parametrize('name,expected', [
    ('eos_activation_established.json', {'10.255.95.1': ['ipv4_unicast']}),
    ('eos_activation_no_default_ipv4.json', {'10.255.92.2': [], '10.255.92.3': [],
                                             '10.255.92.4': ['ipv6_unicast'], '10.255.92.5': []}),
    ('eos_activation_after_af_delete.json', {'10.255.92.2': ['ipv4_unicast'], '10.255.92.3': ['ipv4_unicast'],
                                             '10.255.92.4': ['ipv4_unicast', 'ipv6_unicast'],
                                             '10.255.92.5': ['ipv4_unicast']}),
])
def test_measured_vrf_activation_shapes(name, expected):
    _read, result = parse(name)
    assert {peer: sorted(data['families']) for peer, data in result.value['peers'].items()} == expected
    if name == 'eos_activation_established.json':
        peer = result.value['peers']['10.255.95.1']
        assert peer['session'] == 'Established'
        assert peer['families']['ipv4_unicast']['afi_safi_state'] == 'negotiated'


def test_missing_vrf_is_the_whole_cell_part():
    _read, result = parse('eos_activation_missing.json', cell('NOSUCH'))
    assert result.value == {'vrf': None, 'local_as': None, 'peers': {}}
    (part,) = result.unreadable
    assert (part.key, part.fields, part.reason, part.closes) == ('', None, 'cell_not_readable', 'P-E-BGP-vrf-empty')
    assert 'BGP is disabled' in part.text


def test_unknown_family_is_kept_by_printed_name_and_unsafe_names_are_refused():
    # Families this read has no cell for are kept as names and never decoded.
    read, result = parse('eos_activation_default_families.json', cell('default'))
    value = result.value
    assert value['peers']['10.255.93.3']['families'] == {
        'ipv4_unicast': {'afi_safi_state': 'configured', 'nlris_received': 0, 'nlris_accepted': 0},
        'ipv4Multicast': {}, 'ipv4MplsLabels': {}, 'l2VpnEvpn': {}}
    raw = json.loads(text('eos_activation_default_families.json'))
    raw['vrfs']['default']['peers']['10.255.93.3']['bad name;'] = {}
    with pytest.raises(PackError, match='not safe text'):
        read.parse(json.dumps(raw))
    with pytest.raises(ValueError, match='not safe text'):
        read.schema({**value, 'peers': {'10.255.93.3': {
            **value['peers']['10.255.93.3'], 'families': {'l2VpnEvpn': {'raw': 'x'}}}}})
    with pytest.raises(ValueError, match='invalid fields'):
        read.schema({**value, 'raw': 'router bgp 64512'})


def test_four_objects_one_per_cell_all_enumerating():
    reads = [read for read in bindings.get('bgp', EOS).reads if read.read_id == 'bgp.activation']
    assert sorted((r.cell.to_dict()['vrf'], r.cell.to_dict()['afi'], r.command) for r in reads) == [
        ('default', 'ipv4', DEFAULT_ACTIVATION), ('default', 'ipv6', DEFAULT_ACTIVATION),
        ('{vrf}', 'ipv4', 'show bgp summary vrf {vrf} | json'),
        ('{vrf}', 'ipv6', 'show bgp summary vrf {vrf} | json')]
    assert all(r.enumerates and callable(r.schema) for r in reads)
    assert bindings.read_for(EOS, 'bgp.activation', cell('default', 'ipv6')).command == DEFAULT_ACTIVATION
    assert not any(r.read_id == 'bgp.activation' for r in bindings.get('bgp', 'cisco.ios.ios').reads)


# Decode: the join of design 4.3.

def test_decode_joins_the_activation_read():
    summary = bindings.read_for(EOS, 'bgp.summary', cell('default')).parse(text('eos_summary_default_estab.json'))
    _read, activation = parse('eos_activation_default.json', cell('default'))
    family = bgp.decode('eos-01', {'bgp.summary': summary.value, 'bgp.activation': activation.value}, cell('default'))
    records = {fact.subject.key: fact for fact in family.records}
    assert set(records) == {'10.255.93.3', '10.255.93.4', '192.168.126.10'}
    quiet = records['10.255.93.4']
    assert quiet.values['activated'] is False and quiet.values['remote_as'] == 65094
    assert quiet.unreadable == {'state'} and quiet.reason_for('state') == 'session_state'
    assert quiet.values['prefixes'] is None and quiet.values['age'] is None
    assert records['192.168.126.10'].values['activated'] is True
    assert records['192.168.126.10'].values['state'] == 'Established'
    # Without the activation read every listed peer is activated in the family, as on IOS.
    alone = bgp.decode('eos-01', {'bgp.summary': summary.value}, cell('default'))
    assert {f.subject.key: f.values['activated'] for f in alone.records} == {
        '10.255.93.3': True, '192.168.126.10': True}


@pytest.mark.parametrize('field', ['remote_as', 'local_as', 'vrf'])
def test_decode_refuses_reads_that_disagree(field):
    summary = bindings.read_for(EOS, 'bgp.summary', cell('default')).parse(text('eos_summary_default_estab.json'))
    _read, activation = parse('eos_activation_default.json', cell('default'))
    value = json.loads(json.dumps(activation.value))
    if field == 'remote_as':
        value['peers']['10.255.93.3']['remote_as'] = 65099
    elif field == 'local_as':
        value['local_as'] = 64999
    else:
        value['vrf'] = 'CVAF'
    with pytest.raises(ValueError, match='disagree|differs'):
        bgp.decode('eos-01', {'bgp.summary': summary.value, 'bgp.activation': value}, cell('default'))


def test_an_empty_activation_answer_makes_the_cell_unreadable():
    summary = bindings.read_for(EOS, 'bgp.summary', cell()).parse(text('eos_ipv4_nointerface.json'))
    _read, activation = parse('eos_activation_missing.json', cell('NOSUCH'))
    family = bgp.decode('eos-01', {'bgp.summary': summary.value, 'bgp.activation': activation.value}, cell(),
                        unreadable={'bgp.activation': activation.unreadable})
    assert not family.enumerated and not family.records
    assert family.context.reason_for('*') == 'cell_not_readable'


# Planning: which reads each task seals.

def test_eos_af_task_in_a_vrf_seals_both_reads():
    plan = planning.build_plan([af_task(1, [family('10.255.92.2', True, 'CVAF')])], HOSTVARS)
    assert not plan.problems, plan.problems
    commands = {read.read: read.command for read in plan.reads}
    activated = next(o for o in plan.obligations if o.kind == bgp.NEIGHBOR_ACTIVATED)
    assert sorted(commands[ref] for ref in activated.reads if commands[ref] != 'show clock | json') == [
        'show bgp ipv4 unicast summary vrf CVAF | json', 'show bgp summary vrf CVAF | json']
    process = next(o for o in plan.obligations if o.kind == bgp.PROCESS_PRESENT)
    assert 'show bgp summary vrf CVAF | json' not in {commands[ref] for ref in process.reads}
    assert kinds(plan) == [('', bgp.PROCESS_PRESENT), ('10.255.92.2', bgp.NEIGHBOR_ACTIVATED)]


def test_default_cell_tasks_seal_the_literal_pair_and_ios_seals_no_activation_read():
    plan = planning.build_plan([global_task('10.255.93.4', '65094'),
                                af_task(2, [family('10.255.93.4', False)])], HOSTVARS)
    assert not plan.problems, plan.problems
    commands = {read.read: read.command for read in plan.reads}
    for obligation in plan.obligations:
        sealed = {commands[ref] for ref in obligation.reads} - {'show clock | json'}
        expected = ({DEFAULT_SUMMARY, DEFAULT_ACTIVATION} if obligation.kind in {
            bgp.NEIGHBOR_ACTIVATED, bgp.NEIGHBOR_NOT_ACTIVATED} else {DEFAULT_SUMMARY})
        assert sealed == expected, obligation.kind
    ios = planning.build_plan([{**bgp_task(1, 'ios-01', '10.100.0.2', '65002', '65001'),
                                'start_status': 'paired', 'started_monotonic': 0, 'ended_monotonic': 1}], HOSTVARS)
    assert not ios.problems and all(read.read_id != 'bgp.activation' for read in ios.reads)


# Verdicts on the capture pairs (P5, P6 and the activate: false cases).

def _publish(tmp_path, monkeypatch, sealed, fragment, decision):
    body, _counts = deciding.build_body_and_counts(sealed, [fragment])
    artifact.write(tmp_path, 'af', decision, body, {})
    assert artifact.recomputed_result(decision, body)['status'] == decision.status
    decided_run(tmp_path, monkeypatch, sealed, [fragment])
    if decision.status == 'PASS':
        assert not action(enforce_action, monkeypatch).run().get('failed', False)
    else:
        with pytest.raises(AnsibleError):
            action(enforce_action, monkeypatch).run()
    spool.close_run()


def test_p5_global_then_af_default(monkeypatch, tmp_path):
    tasks = [global_task('192.168.126.10', '64513'), af_task(2, [family('192.168.126.10', True)])]
    assert all(classified(item)[0].klass == classify.SUPPORTED_CONFIG for item in tasks)
    plan, sealed, fragment, decision, _commands = decided(tasks, default_responses())
    assert kinds(plan) == [('', bgp.PROCESS_PRESENT), ('192.168.126.10', bgp.NEIGHBOR_CONFIGURED),
                           ('192.168.126.10', bgp.NEIGHBOR_ACTIVATED), ('192.168.126.10', bgp.SESSION_ESTABLISHED)]
    by_id = {o.obligation_id: o.kind for o in plan.obligations}
    proven = {by_id[f.obligation_id] for f in decision.findings if f.status == 'met'}
    assert {bgp.PROCESS_PRESENT, bgp.NEIGHBOR_CONFIGURED, bgp.NEIGHBOR_ACTIVATED} <= proven, decision
    _publish(tmp_path, monkeypatch, sealed, fragment, decision)


def test_p6_vrf_split_across_both_modules_established(monkeypatch, tmp_path):
    tasks = [vrf_task(), af_task(2, [family('10.255.95.1', True, 'CVAF')], as_number='65002')]
    plan, sealed, fragment, decision, commands = decided(tasks, {
        'show bgp ipv4 unicast summary vrf CVAF | json': text('eos_established.json'),
        'show bgp summary vrf CVAF | json': text('eos_activation_established.json')})
    assert decision.status == 'PASS', decision
    assert 'show bgp summary vrf CVAF | json' in commands
    assert kinds(plan) == [('', bgp.PROCESS_PRESENT), ('10.255.95.1', bgp.NEIGHBOR_CONFIGURED),
                           ('10.255.95.1', bgp.NEIGHBOR_ACTIVATED), ('10.255.95.1', bgp.SESSION_ESTABLISHED)]
    _publish(tmp_path, monkeypatch, sealed, fragment, decision)


def test_p6_against_the_unreachable_vrf_peer_fails_only_on_establishment():
    tasks = [vrf_task(peer='10.255.92.2', remote=65092, local=64512),
             af_task(2, [family('10.255.92.2', True, 'CVAF')])]
    plan, _sealed, _fragment, decision, _commands = decided(tasks, {
        'show bgp ipv4 unicast summary vrf CVAF | json': text('eos_ipv4_nointerface.json'),
        'show bgp summary vrf CVAF | json': text('eos_activation_cvaf_noif.json')})
    by_id = {o.obligation_id: o.kind for o in plan.obligations}
    status = {by_id[f.obligation_id]: f.status for f in decision.findings}
    assert status == {bgp.PROCESS_PRESENT: 'met', bgp.NEIGHBOR_CONFIGURED: 'met',
                      bgp.NEIGHBOR_ACTIVATED: 'met', bgp.SESSION_ESTABLISHED: 'failed'}, decision
    assert decision.status == 'FAIL' and decision.codes == ['CONVERGENCE_TIMEOUT']


def test_activated_is_refuted_for_a_peer_active_in_another_family_only():
    tasks = [af_task(1, [family('10.255.92.4', True, 'CVAF')])]
    _plan, _sealed, _fragment, decision, _commands = decided(tasks, {
        'show bgp ipv4 unicast summary vrf CVAF | json': text('eos_ipv4_nointerface.json'),
        'show bgp summary vrf CVAF | json': text('eos_activation_cvaf_noif.json')})
    assert decision.status == 'FAIL' and decision.codes == ['STATE_MISMATCH'], decision
    assert 'neighbor 10.255.92.4 is not activated in IPv4 unicast on eos-01' in decision.summary


def _not_activated(peer, remote):
    return [global_task(peer, remote), af_task(2, [family(peer, False)])]


def test_activate_false_passes_when_the_peer_is_configured_and_not_activated(monkeypatch, tmp_path):
    tasks = _not_activated('10.255.93.4', '65094')
    assert classified(tasks[1])[0].klass == classify.SUPPORTED_CONFIG
    plan, sealed, fragment, decision, _commands = decided(tasks, default_responses())
    assert kinds(plan) == [('', bgp.PROCESS_PRESENT), ('10.255.93.4', bgp.NEIGHBOR_NOT_ACTIVATED)]
    # Configured and its remote AS are verified on the activation read by the same obligation.
    (quiet,) = [o for o in plan.obligations if o.peer]
    assert [(row.field, row.expected, row.human_read) for row in quiet.rows] == [
        ('remote_as', c.Equals(65094), 'bgp.activation / remote_as'),
        ('activated', c.Equals(False), 'bgp.activation / activated')]
    assert decision.status == 'PASS', decision
    _publish(tmp_path, monkeypatch, sealed, fragment, decision)


def test_activate_false_fails_when_the_module_deleted_the_neighbor():
    # The measured explicit case: the module sends `no neighbor X` and the device no longer
    # lists the peer. Here the device's own answer does not list 10.255.92.2 in the default VRF.
    plan, _sealed, _fragment, decision, _commands = decided(_not_activated('10.255.92.2', '65092'),
                                                            default_responses())
    assert decision.status == 'FAIL' and decision.codes == ['STATE_MISMATCH'], decision
    by_id = {o.obligation_id: o for o in plan.obligations}
    failed = {by_id[f.obligation_id].kind: f.detail for f in decision.findings if f.status == 'failed'}
    assert failed[bgp.NEIGHBOR_NOT_ACTIVATED] == 'neighbor 10.255.92.2 is not configured in VRF default'
    assert set(failed) == {bgp.NEIGHBOR_NOT_ACTIVATED}


def test_activate_false_fails_when_the_neighbor_is_still_active():
    # The measured implicit case: the module sends nothing and the peer stays activated.
    _plan, _sealed, _fragment, decision, _commands = decided(_not_activated('10.255.93.3', '65093'),
                                                             default_responses())
    assert decision.status == 'FAIL' and decision.codes == ['STATE_MISMATCH'], decision
    assert ('neighbor 10.255.93.3 is activated in IPv4 unicast on eos-01; observed activated: true'
            in decision.summary)


def test_missing_vrf_makes_every_af_claim_unavailable():
    tasks = [af_task(1, [family('10.255.92.2', True, 'NOSUCH')])]
    _plan, _sealed, _fragment, decision, _commands = decided(tasks, {
        'show bgp ipv4 unicast summary vrf NOSUCH | json': text('eos_missing.json'),
        'show bgp summary vrf NOSUCH | json': text('eos_activation_missing.json')})
    assert decision.status == 'FAIL' and decision.codes == ['EVIDENCE_UNAVAILABLE'], decision
    assert 'cell_not_readable' in decision.summary


# Intake (address-family tasks, including activate: false).

def test_replaced_claims_the_named_subject_only(monkeypatch, tmp_path):
    item = af_task(1, [family('10.255.92.2', True, 'CVAF')], state='replaced')
    assert classified(item)[0].klass == classify.SUPPORTED_CONFIG
    plan, _sealed, _fragment, decision, _commands = decided([item], {
        'show bgp ipv4 unicast summary vrf CVAF | json': text('eos_ipv4_nointerface.json'),
        'show bgp summary vrf CVAF | json': text('eos_activation_cvaf_noif.json')})
    assert kinds(plan) == [('', bgp.PROCESS_PRESENT), ('10.255.92.2', bgp.NEIGHBOR_ACTIVATED)]
    activated = next(o for o in plan.obligations if o.kind == bgp.NEIGHBOR_ACTIVATED)
    assert [(row.field, row.expected) for row in activated.rows] == [('activated', c.Equals(True))]
    assert decision.status == 'PASS', decision
    gaps = sorted(entry['path'] for entry in plan.coverage if entry.get('reason') == 'no_platform_default')
    # The module writes activation only, so nothing it leaves unnamed is reset.
    assert gaps == []


def test_two_entries_for_one_afi_and_vrf_are_refused():
    item = af_task(1, [family('10.255.92.2', True, 'CVAF'),
                       {**family('10.255.92.3', True, 'CVAF'), 'safi': 'multicast'}])
    result, _captured = classified(item)
    assert result.klass == classify.UNSUPPORTED and result.availability_reason == 'no_admission_for_leaf'
    assert 'config.address_family[1]' in result.reason
    other_vrf = af_task(1, [family('10.255.92.2', True, 'CVAF'), family('10.255.93.3', True)])
    assert classified(other_vrf)[0].klass == classify.SUPPORTED_CONFIG


@pytest.mark.parametrize('neighbor,leaf', [
    ({'activate': True}, 'config.address_family[0].neighbor[0].peer'),
    ({'peer': '10.255.92.02', 'activate': True}, 'config.address_family[0].neighbor[0].peer'),
])
def test_neighbor_identity_must_be_a_canonical_address(neighbor, leaf):
    item = af_task(1, [{'afi': 'ipv4', 'vrf': 'CVAF', 'neighbor': [neighbor]}])
    result, _captured = classified(item)
    assert result.klass == classify.UNSUPPORTED and leaf in result.reason


def test_unread_family_and_unset_activation():
    evpn = af_task(1, [family('10.255.92.2', True, 'CVAF', afi='evpn')])
    assert classified(evpn)[0].availability_reason == 'no_reader_for_cell'
    silent = af_task(1, [{'afi': 'ipv4', 'neighbor': [{'peer': '10.255.93.3', 'weight': 10}]}])
    result, captured = classified(silent)
    assert result.availability_reason == 'no_subject_in_scope'
    records = classify.coverage_for(captured, result)
    assert {r['path'] for r in records if r['path']} >= {'config.address_family[0].neighbor[0].weight'}


@pytest.mark.parametrize('state', ['deleted', 'overridden'])
def test_af_deletion_states_name_their_reason(state):
    item = af_task(1, [family('10.255.92.2', True, 'CVAF')], state=state)
    result, _captured = classified(item)
    assert result.availability_reason == 'unsupported_state'
    assert adapters.for_action(AF).state_reasons[state] in result.reason
    rendered = catalogue.render('bgp')
    assert 'no reason declared' not in rendered
    assert f'bgp | {EOS} | {AF} | merged, replaced | ' in rendered


def test_activate_false_is_admitted_under_merged():
    item = af_task(1, [family('10.255.93.4', False)])
    assert classified(item)[0].klass == classify.SUPPORTED_CONFIG
    (produced,) = adapters.for_action(AF).to_assertions('eos-01', item['fields'], bindings.get('bgp', EOS))
    assert {a.attribute: a.value for a in produced.assertions} == {'local_as': 64512, 'activated': False}


def test_the_retired_activation_attribute_appears_nowhere():
    # The vendor leaf `config.bgp.default.ipv4_unicast` and the activation read's own family
    # key are different names; the retired converg attribute and kind must not come back.
    retired = ('"ipv4_unicast"' + ', c.Kind', 'ipv4_unicast_active', "'ipv4_unicast': True",
               '"ipv4_unicast": True', 'IPV4_UNICAST_ACTIVE', 'ipv4_unicast=')
    for path in [*ROOT.joinpath('plugins').rglob('*.py'), *ROOT.joinpath('tests').rglob('*.py'),
                 *ROOT.joinpath('tests/guard_proofs').glob('*.json')]:
        if path.name == Path(__file__).name:
            continue
        source = path.read_text()
        assert not any(word in source for word in retired), path
    assert 'ipv4_unicast' not in {attribute.name for attribute in bgp.ATTRIBUTES}
    assert 'activated' in {attribute.name for attribute in bgp.ATTRIBUTES}
    assert bgp.NEIGHBOR_ACTIVATED == 'bgp.neighbor.activated'


def test_af_only_activation_derives_no_remote_as_claim():
    intent = replace(bgp_intent_af(), assertions=(c.Assertion('local_as', 64512), c.Assertion('activated', True)))
    derived = bgp.omega([intent])
    assert sorted(item.kind for item in derived) == [bgp.NEIGHBOR_ACTIVATED, bgp.PROCESS_PRESENT]


def bgp_intent_af():
    from assertion_fixtures import bgp_intent

    return bgp_intent('eos-01', '10.255.92.2', local_as=64512, activated=True, cell=cell())


def test_as_number_is_required_by_the_module():
    adapter = adapters.for_action(AF)
    fields = adapter.extract({'config': {'address_family': [family('10.255.92.2', True, 'CVAF')]},
                              'state': 'merged'})
    assert adapter.invalid_fields(fields) == ('config.as_number',)
    assert adapter.subject_keys('eos-01', fields) == (c.SubjectKey('eos-01', cell(), '10.255.92.2'),)


# replaced resets only the attributes the module writes.

def _enabled_global(peer, remote, sequence=1):
    adapter = adapters.for_action('arista.eos.eos_bgp_global')
    args = {'config': {'as_number': '64512', 'neighbor': [
        {'neighbor_address': peer, 'remote_as': remote, 'shutdown': False}]}, 'state': 'merged'}
    return {'sequence': sequence, 'action': 'arista.eos.eos_bgp_global', 'host': 'eos-01',
            'args_available': True, 'arg_keys': sorted(args), 'fields': adapter.extract(args),
            'start_status': 'paired', 'started_monotonic': 0, 'ended_monotonic': 1}


def _compiled(tasks):
    from ansible_collections.converg.verify.plugins.plugin_utils import intent

    items = intent.compile_intent([CapturedTask.from_dict(item) for item in tasks])
    return {item.subject.key: item for item in items}


def _claims(item):
    return {a.attribute: (a.value, a.polarity) for a in item.assertions}


def _gaps(item):
    from ansible_collections.converg.verify.plugins.plugin_utils import engine

    return engine.default_gaps(bgp.CATEGORY, item)


ASSERTED = c.Polarity.ASSERTED


def test_af_replaced_keeps_the_global_claims_it_never_writes():
    peer = '192.168.126.10'
    tasks = [_enabled_global(peer, '64513'),
             af_task(2, [family(peer, True)], state='replaced')]
    item = _compiled(tasks)[peer]
    assert _claims(item) == {'present': (True, ASSERTED), 'local_as': (64512, ASSERTED),
                             'remote_as': (64513, ASSERTED), 'enabled': (True, ASSERTED),
                             'activated': (True, ASSERTED)}
    assert item.state == 'replaced' and item.resets == frozenset({'activated'})
    assert _gaps(item) == ()
    plan, _sealed, _fragment, _decision, _commands = decided(tasks, default_responses())
    assert not [entry for entry in plan.coverage if entry.get('reason') == 'no_platform_default']
    configured = next(o for o in plan.obligations if o.kind == bgp.NEIGHBOR_CONFIGURED)
    assert dict(configured.expected) == {'remote_as': 64513}


def test_af_replaced_then_global_merged_keeps_the_narrow_reset():
    peer = '192.168.126.10'
    item = _compiled([af_task(1, [family(peer, True)], state='replaced'),
                      _enabled_global(peer, '64513', sequence=2)])[peer]
    assert _claims(item) == {'present': (True, ASSERTED), 'local_as': (64512, ASSERTED),
                             'remote_as': (64513, ASSERTED), 'enabled': (True, ASSERTED),
                             'activated': (True, ASSERTED)}
    # The later merged task keeps the replaced state but never widens what it reset.
    assert item.state == 'replaced' and item.resets == frozenset({'activated'})
    assert _gaps(item) == ()


def test_global_replaced_then_af_replaced_keeps_the_wide_reset():
    from ansible_collections.converg.verify.plugins.plugin_utils import engine

    peer = '192.168.126.10'
    binding = bindings.get('bgp', EOS)
    subject = c.SubjectKey('eos-01', cell('default'), peer)
    wide = engine.assert_named(bgp.CATEGORY, binding, subject,
                               {'present': True, 'remote_as': 64513}, 'replaced', (1,))
    narrow = adapters.for_action(AF).to_assertions(
        'eos-01', af_task(2, [family(peer, False)], state='replaced')['fields'], binding)
    composed, = engine.compose(bgp.CATEGORY, [wide, *(replace(n, sources=(2,)) for n in narrow)],
                               {EOS: binding})
    # This synthetic wide reset covers every attribute. Its unnamed process leaves stay gaps.
    assert _claims(composed) == {'present': (True, ASSERTED), 'remote_as': (64513, ASSERTED),
                                 'local_as': (64512, ASSERTED), 'activated': (False, ASSERTED)}
    assert composed.state == 'replaced' and composed.resets is None
    assert _gaps(composed) == ('enabled', 'router_id', 'log_neighbor_changes', 'default_ipv4_unicast', 'vrfs')
    narrow_first, = engine.compose(bgp.CATEGORY, [replace(narrow[0], sources=(1,)),
                                                  replace(wide, sources=(2,))], {EOS: binding})
    # A wide replace after the narrow one resets activated, the one claim it does not name.
    assert set(_claims(narrow_first)) == {'present', 'remote_as'}
    assert narrow_first.resets is None
    assert set(_gaps(narrow_first)) == {'enabled', 'local_as', 'activated',
                                        'router_id', 'log_neighbor_changes', 'default_ipv4_unicast', 'vrfs'}


def test_resets_survive_the_artifact_round_trip():
    peer = '192.168.126.10'
    item = _compiled([af_task(1, [family(peer, True)], state='replaced')])[peer]
    stored = item.to_dict()
    assert stored['state'] == 'replaced' and stored['resets'] == ['activated']
    artifact._validate_intent(stored, 0)
    with pytest.raises(artifact.ArtifactError):
        artifact._validate_intent({**stored, 'resets': ['no_such_attribute']}, 0)
    implicit_merged = {key: value for key, value in stored.items() if key != 'state'}
    with pytest.raises(artifact.ArtifactError, match='resets is not a sorted set'):
        artifact._validate_intent(implicit_merged, 0)
    merged = _compiled([af_task(1, [family(peer, True)])])[peer]
    assert merged.resets is None and 'resets' not in merged.to_dict()


def test_a_gap_belongs_to_the_replaced_task_that_reset_it(monkeypatch):
    from ansible_collections.converg.verify.plugins.plugin_utils import intent

    # Keep the global writer available while composing both writers' reset ownership.
    monkeypatch.setattr(adapters.for_action('arista.eos.eos_bgp_global'), 'states',
                        frozenset({'merged', 'replaced'}))
    peer = '192.168.126.10'
    wide = _enabled_global(peer, '64513')
    wide['fields'] = {**wide['fields'], 'state': 'replaced'}
    wide['fields']['neighbors'] = [{k: v for k, v in n.items() if k != 'shutdown'}
                                   for n in wide['fields']['neighbors']]
    tasks = [CapturedTask.from_dict(item) for item in
             (wide, af_task(2, [family(peer, True)], state='replaced'))]
    records = planning._default_gap_coverage(intent.compile_intent(tasks), tasks)
    assert [(r['sequence'], r['action'], r['path']) for r in records] == [
        (1, 'arista.eos.eos_bgp_global', 'router_id'),
        (1, 'arista.eos.eos_bgp_global', 'enabled')]


def test_a_narrow_reset_fills_no_default_it_did_not_reset():
    from ansible_collections.converg.verify.plugins.plugin_utils import engine
    from test_contract import subject
    from test_replaced_state import probe_binding_for, probe_category

    category = probe_category()
    binding = probe_binding_for(category)
    platforms = {binding.platform: binding}

    def lone(resets):
        item = engine.assert_named(category, binding, subject(), {'mtu': 9000}, 'replaced', (1,),
                                   resets=resets)
        item, = engine.compose(category, [item], platforms)
        filled = engine.fill_defaults(category, binding, item)
        return ({a.attribute: (a.value, a.polarity) for a in filled.assertions},
                engine.default_gaps(category, item))

    # enabled has a platform default; a reset that leaves it out keeps it unclaimed and quiet.
    assert lone({'mtu', 'members'}) == ({'mtu': (9000, ASSERTED)}, ('members',))
    assert lone({'enabled', 'mtu'})[0] == {'mtu': (9000, ASSERTED), 'enabled': (True, c.Polarity.DEFAULT)}
    wide = lone(None)
    assert wide[0]['enabled'] == (True, c.Polarity.DEFAULT)
    assert wide[1] == ('members', 'settings', 'entries')
    earlier = engine.assert_named(category, binding, subject(), {'enabled': False}, 'merged', (1,))
    narrow = engine.assert_named(category, binding, subject(), {'mtu': 9000}, 'replaced', (2,),
                                 resets={'mtu'})
    item, = engine.compose(category, [earlier, narrow], platforms)
    assert item.get('enabled') is False and item.resets == frozenset({'mtu'})
    with pytest.raises(ValueError, match='resets names an attribute outside the category'):
        engine.assert_named(category, binding, subject(), {'mtu': 9000}, 'replaced', resets={'nope'})


# A peer the activation read lists but the family summary does not carries its reason.

NOT_LISTED = ('not listed in the IPv4 unicast summary; '
              'EOS lists session state per family only for activated peers')


def test_the_not_listed_state_is_named_in_the_verdict():
    from ansible_collections.converg.verify.plugins.plugin_utils import facts, verdict

    tasks = _not_activated('10.255.93.4', '65094')
    plan, _sealed, _fragment, decision, _commands = decided(tasks, default_responses())
    assert decision.status == 'PASS'
    assert f'bgp on eos-01: 10.255.93.4 state unreadable (session_state; {NOT_LISTED})' in decision.summary
    quiet = next(o for o in plan.obligations if o.kind == bgp.NEIGHBOR_NOT_ACTIVATED)
    # A state claim on the same peer, decoded with the activation read in its group.
    established = next(o for o in observe([global_task('10.255.93.4', '65094')], default_responses())[0].obligations
                       if o.kind == bgp.SESSION_ESTABLISHED)
    established = replace(established, reads=quiet.reads)
    _plan, _s, _f, observed, _c = observe(tasks, default_responses())
    index = facts.FactIndex(plan.reads, observed, [established])
    failures = verdict._row_failures(established, index.history(established)[-1], index)
    assert 'unreadable (session_state)' in failures['EVIDENCE_UNAVAILABLE']
    assert failures['EVIDENCE_UNAVAILABLE'].endswith(NOT_LISTED), failures


def test_unreadable_text_explains_an_unreadable_field_only():
    subject = c.SubjectKey('eos-01', cell('default'), '10.255.93.4')
    values = {'key': '10.255.93.4', 'local_as': 64512, 'present': True, 'remote_as': 65094,
              'prefixes': None, 'age': None, 'activated': False}
    record = c.FactRecord(subject, bgp.FIELDS, values, frozenset({'state'}), {'state': 'session_state'},
                          {'state': NOT_LISTED})
    assert record.text_for('state') == NOT_LISTED and record.text_for('remote_as') == ''
    with pytest.raises(ValueError, match='needs a reason'):
        c.FactRecord(subject, bgp.FIELDS, values, frozenset({'state'}), {}, {'state': NOT_LISTED})
    with pytest.raises(ValueError, match='must be a sentence'):
        c.FactRecord(subject, bgp.FIELDS, values, frozenset({'state'}), {'state': 'session_state'},
                     {'state': ''})


# One baseline read per device command.

def test_the_eos_baseline_sends_each_command_once():
    from ansible_collections.converg.verify.plugins.plugin_utils import baseline

    reads = baseline.read_set('eos-01', EOS)
    commands = [read.command for read in reads]
    assert len(commands) == len(set(commands)), commands
    assert [(read.read_id, read.cell) for read in reads if read.command == DEFAULT_ACTIVATION] == [
        ('bgp.activation', cell('default'))]


def test_one_command_read_by_two_parsers_stays_two_baseline_reads(monkeypatch):
    from types import SimpleNamespace

    from ansible_collections.converg.verify.plugins.plugin_utils import baseline

    first = bindings.read_for(EOS, 'bgp.activation', cell('default'))
    second = bindings.read_for(EOS, 'bgp.activation', cell('default', 'ipv6'))
    same = SimpleNamespace(platform=EOS, reads=(first, second))
    other = SimpleNamespace(platform=EOS, reads=(first, replace(second, parse=lambda text: {})))
    monkeypatch.setattr(baseline.packs, 'get', lambda platform: SimpleNamespace(shared_reads=()))
    monkeypatch.setattr(baseline.bindings, 'declared', lambda: [same])
    assert [read.cell for read in baseline.read_set('eos-01', EOS)] == [cell('default')]
    monkeypatch.setattr(baseline.bindings, 'declared', lambda: [other])
    assert [read.cell for read in baseline.read_set('eos-01', EOS)] == [cell('default'), cell('default', 'ipv6')]


# The activation read never widens the preservation domain.

def _preservation_text(obligations, policy):
    from ansible_collections.converg.verify.plugins.plugin_utils import facts, preservation

    report = preservation.evaluate({'enabled': True, 'excluded': {}, 'started_monotonic': 10}, ['eos-01'],
                                   facts.FactIndex([], [], []), obligations, policy)
    return report['scope'], [item['detail'] for item in report['open']]


@pytest.mark.parametrize('afi', [None, 'ipv4', 'ipv6'])
def test_the_activation_read_leaves_the_preservation_domain_as_the_summary_declares(monkeypatch, afi):
    plan = observe([global_task('192.168.126.10', '64513')], default_responses())[0]
    established = next(o for o in plan.obligations if o.kind == bgp.SESSION_ESTABLISHED)
    obligations = [] if afi is None else [replace(established, cell=cell('default', afi))]
    current = _preservation_text(obligations, plan.sampling_policy)
    binding = bindings.get('bgp', EOS)
    summary_only = replace(binding, reads=tuple(read for read in binding.reads
                                                if read.read_id != 'bgp.activation' or read.parameters))
    monkeypatch.setitem(bindings.REGISTRY, ('bgp', EOS), summary_only)
    assert current == _preservation_text(obligations, plan.sampling_policy)


def test_the_catalogue_names_the_reads_each_platform_adds_to_a_kind():
    lines = catalogue.render('bgp').splitlines()
    reads = {(line.split(' | ')[1], line.split(' | ')[2]): line.split(' | ')[3]
             for line in lines if line.startswith('bgp | ') and ' | bgp.neighbor.' in line}
    assert reads[EOS, bgp.NEIGHBOR_ACTIVATED] == 'bgp.summary, bgp.activation'
    assert reads[EOS, bgp.NEIGHBOR_NOT_ACTIVATED] == 'bgp.summary, bgp.activation'
    assert reads[EOS, bgp.NEIGHBOR_CONFIGURED] == 'bgp.summary'
    assert reads['cisco.ios.ios', bgp.NEIGHBOR_ACTIVATED] == 'bgp.summary'


@pytest.mark.parametrize('afi,family', [('ipv4', 'IPv4 unicast'), ('ipv6', 'IPv6 unicast')])
def test_a_missing_configured_neighbor_names_its_own_family(afi, family):
    plan = observe([global_task('192.168.126.10', '64513')], default_responses())[0]
    configured = next(o for o in plan.obligations if o.kind == bgp.NEIGHBOR_CONFIGURED)
    row, = bgp.rows_for(replace(configured, cell=cell('default', afi)))
    assert row.missing_detail == (
        f'neighbor 192.168.126.10 has no row in the {family} summary on eos-01; it is either not '
        f'configured or not activated in {family}, and this read cannot tell which.')
