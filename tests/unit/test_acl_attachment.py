"""Interface attachment claims through production planning, observation and replay."""
import json
from pathlib import Path

import pytest
from ansible.errors import AnsibleError
from ansible_collections.converg.verify.plugins.plugin_utils import (
    adapters,
    artifact,
    bindings,
    catalogue,
    deciding,
    observing,
    packs,
    planning,
    spool,
)
from ansible_collections.converg.verify.plugins.plugin_utils import contract as c
from ansible_collections.converg.verify.plugins.plugin_utils.bindings import (
    acl_attachment_fields as f,
)
from ansible_collections.converg.verify.plugins.plugin_utils.bindings import (
    ios_acl_attachment,
)
from ansible_collections.converg.verify.plugins.plugin_utils.categories import (
    acl_attachment as category,
)
from ansible_collections.converg.verify.plugins.plugin_utils.packs import interface_blocks as ib
from test_deciding import action, decided_run, enforce_action
from test_observing import Clock
from test_seal_logic import HOSTVARS, bgp_task

FIX = Path(__file__).parent / 'fixtures'
IOS, EOS = ib.IOS, ib.EOS


@pytest.fixture(autouse=True)
def clean_spool():
    spool.close_run()
    spool.clear_capture_failure()
    yield
    spool.close_run()
    spool.clear_capture_failure()


def interface(name, **slots):
    return {'name': name, 'access_groups': [
        {'afi': afi, 'acls': [{'name': value, 'direction': slot.split('_')[1]}
                             for slot, value in slots.items() if slot.startswith(afi)]}
        for afi in ('ipv4', 'ipv6') if any(slot.startswith(afi) for slot in slots)]}


def task(platform, config, state='merged'):
    vendor = 'ios' if platform == IOS else 'eos'
    name = f'{"cisco" if vendor == "ios" else "arista"}.{vendor}.{vendor}_acl_interfaces'
    args = {'state': state, 'config': config}
    return {'sequence': 1, 'host': f'{vendor}-01', 'action': name, 'args_available': True,
            'arg_keys': sorted(args), 'fields': adapters.for_action(name).extract(args)}


def plan_for(task_value, *, preservation=False, samples=3):
    plan = planning.build_plan([task_value], HOSTVARS, preservation_enabled=preservation,
        sampling_policy=planning.SamplingPolicy(initial_delay=0, interval=1, deadline=4,
                                               required_samples=samples, read_timeout=1))
    assert not plan.problems, plan.problems
    plan.run_id, plan.observation_started_at = 'attachment-test', 10
    return plan


def observe(plan, captures):
    clock = Clock()
    clock.seconds = 10
    commands = {read.command: captures[read.read_id] for read in plan.reads}
    device = plan.reads[0].device
    observations, _ = observing.observe_device(device, packs.for_platform(plan.packs[device]),
        [item.to_dict() for item in plan.obligations], lambda command, timeout: commands[command],
        reads=plan.reads, policy=plan.sampling_policy, started_at=10,
        now=clock.now, sleep=clock.sleep, utcnow=lambda: '2026-09-28T00:00:20Z')
    sealed = json.loads(json.dumps({**plan.to_dict(), 'digest': plan.digest()}))
    fragments = [{'device': device, 'plan_digest': plan.digest(),
                  'observations': [item.to_dict() for item in observations]}]
    return sealed, fragments, clock


def publish(tmp_path, monkeypatch, sealed, fragments, status, captured):
    result = deciding.reconcile(sealed, fragments)
    assert result.status == status, (result.codes, result.summary)
    body, _ = deciding.build_body_and_counts(sealed, fragments)
    written = artifact.write(tmp_path / 'written', sealed['run_id'], result, body, {})
    assert written.path.is_file()
    assert artifact.recomputed_result(result, body)['status'] == status
    run = decided_run(tmp_path, monkeypatch, sealed, fragments, records=[captured])
    assert spool.read_document(run, 'verdict')['status'] == status
    if status == 'PASS':
        assert action(enforce_action, monkeypatch).run()['converg_status'] == 'PASS'
    else:
        with pytest.raises(AnsibleError):
            action(enforce_action, monkeypatch).run()
    return result, body


def ios_captures(name='after'):
    raw = (FIX / f'ios_acl_attachment_a3_{name}.txt').read_text()
    return {f.SLOTS_READ: raw, ib.PLATFORM_INTERFACES: raw}


def eos_captures(name='pe9'):
    return {f.SUMMARY4: (FIX / f'eos_acl_ipv4_summary_veos_{name}.json').read_text(),
            f.SUMMARY6: (FIX / f'eos_acl_ipv6_summary_veos_{name}.json').read_text(),
            ib.PLATFORM_INTERFACES: (FIX / f'eos_interfaces_section_veos_{name}.txt').read_text()}


def a3_task(state='merged'):
    return task(IOS, [interface('Gi3', ipv4_in='CV_IN', ipv6_in='CV6_IN'),
                      interface('Gi4', ipv4_in='CV_NODEF', ipv4_out='CV_IN')], state)


def pe9_task(state='merged'):
    return task(EOS, [interface('ethernet1', ipv4_in='CONVERG_ACL_V4', ipv4_out='CONVERG_ACL_SAME', ipv6_in='CONVERG_ACL_V6')], state)


@pytest.mark.parametrize('phase,status', [('before', 'FAIL'), ('after', 'PASS')])
def test_ios_a3_gate(tmp_path, monkeypatch, phase, status):
    captured = a3_task()
    plan = plan_for(captured)
    assert {read.cell for read in plan.reads} == {c.Cell()}
    assert {item.peer for item in plan.obligations} == {'GigabitEthernet3', 'GigabitEthernet4'}
    expected = next(item.expected for item in plan.obligations if item.obligation_id == next(ob.obligation_id for ob in plan.obligations if ob.peer == 'GigabitEthernet3'))
    assert expected == {'ipv4_in': 'CV_IN', 'ipv6_in': 'CV6_IN'}
    sealed, fragments, _ = observe(plan, ios_captures(phase))
    result, _ = publish(tmp_path, monkeypatch, sealed, fragments, status, captured)
    if phase == 'before':
        assert 'STATE_MISMATCH' in result.codes


@pytest.mark.parametrize('clear,status', [(True, 'PASS'), (False, 'FAIL')])
def test_replaced_clears_other_slots(tmp_path, monkeypatch, clear, status):
    captured = task(IOS, [interface('Gi4', ipv4_out='CV_IN')], 'replaced')
    plan = plan_for(captured)
    empty = next(item for item in plan.obligations if item.kind == category.EMPTY)
    assert empty.expected == {'ipv4_in': None, 'ipv6_in': None, 'ipv6_out': None}
    captures = ios_captures()
    if clear:
        # Controlled removal from the A3 capture, not a new claimed device capture.
        captures = {key: raw.replace(' ip access-group CV_NODEF in\n', '') for key, raw in captures.items()}
    sealed, fragments, _ = observe(plan, captures)
    result, _ = publish(tmp_path, monkeypatch, sealed, fragments, status, captured)
    if not clear:
        assert 'STATE_MISMATCH' in result.codes


@pytest.mark.parametrize('case,state,slots', [('m6a', 'merged', {'ipv4_in': 'CONVERG_ACL_ORD'}),
    ('m6b', 'replaced', {'ipv4_out': 'CONVERG_ACL_V4'})])
def test_module_commands_claim_the_same_slots(tmp_path, monkeypatch, case, state, slots):
    module = json.loads((FIX / f'ios_acl_result_{case}.json').read_text())
    raw = (FIX / f'ios_interfaces_section_{case}.txt').read_text()
    captured = task(IOS, [interface('lo101', **slots)], state)
    plan = plan_for(captured)
    expected = {key: value for item in plan.obligations for key, value in item.expected.items()}
    assert expected == (slots if state == 'merged' else {slot: slots.get(slot) for slot in f.SLOTS})
    assert module['commands'] == (['interface Loopback101', 'ip access-group CONVERG_ACL_ORD in'] if case == 'm6a' else
        ['interface Loopback101', 'ip access-group CONVERG_ACL_V4 out', 'no ip access-group CONVERG_ACL_ORD in',
         'no ipv6 traffic-filter CONVERG_ACL_V6 in'])
    sealed, fragments, _ = observe(plan, {f.SLOTS_READ: raw, ib.PLATFORM_INTERFACES: raw})
    publish(tmp_path, monkeypatch, sealed, fragments, 'PASS', captured)


def test_eos_activation_samples_and_service_points(tmp_path, monkeypatch):
    captured = pe9_task()
    plan = plan_for(captured)
    sealed, fragments, clock = observe(plan, eos_captures())
    result, body = publish(tmp_path, monkeypatch, sealed, fragments, 'PASS', captured)
    assert clock.seconds >= 12
    assert all(len(item['rounds']) >= 3 for item in fragments[0]['observations'])
    assert any(item.kind == category.ACTIVE for item in plan.obligations)
    assert all(row.temporal == 'stable' and row.ceiling == 'points'
               for item in plan.obligations if item.kind == category.ACTIVE for row in item.rows)
    values = {read.read_id: bindings.read_for(EOS, read.read_id, read.cell).parse(eos_captures()[read.read_id])
              for read in plan.reads}
    facts = category.decode('eos-01', values, c.Cell(), unreadable={})
    assert {fact.subject.key for fact in facts.records} == {'Ethernet1', 'Ethernet2', 'Management1'}
    assert all(not key.endswith('_defined') for fact in facts.records for key in fact.values)
    assert 'control-plane' in eos_captures()[f.SUMMARY4]
    assert result.status == 'PASS' and body


@pytest.mark.parametrize('case,slots', [('pe9u', {'ipv4_in': 'CONVERG_ACL_UNDEFINED', 'ipv6_out': 'CONVERG_ACL_UNDEF6'})])
def test_eos_inactive_waits_for_deadline(tmp_path, monkeypatch, case, slots):
    captured = task(EOS, [interface('Ethernet2', **slots)])
    plan = plan_for(captured)
    sealed, fragments, clock = observe(plan, eos_captures(case))
    result, _ = publish(tmp_path, monkeypatch, sealed, fragments, 'FAIL', captured)
    assert 'CONVERGENCE_TIMEOUT' in result.codes
    assert clock.seconds >= 14
    assert 'inactive' in result.summary
    assert any(item.status == 'met' for item in result.findings)
    assert len(fragments[0]['observations'][0]['rounds']) > plan.sampling_policy.required_samples


@pytest.mark.parametrize('case', ['ne4', 'ne5'])
def test_eos_wrong_direction_or_interface(tmp_path, monkeypatch, case):
    captured = pe9_task()
    sealed, fragments, _ = observe(plan_for(captured), eos_captures(case))
    result, _ = publish(tmp_path, monkeypatch, sealed, fragments, 'FAIL', captured)
    assert 'STATE_MISMATCH' in result.codes


@pytest.mark.parametrize('name', ['Loopback104', 'Vlan104'])
def test_eos_uncertified_task_remains_unclaimed(name):
    plan = unclaimed_plan(task(EOS, [interface(name, ipv4_in='CV_IN')]))
    assert not any(item.category == 'acl_attachment' for item in plan.obligations) and not plan.problems
    plan.coverage = [item for item in plan.coverage if item['sequence'] == 1]
    assert plan.coverage and all(item['disposition'] == 'unclaimed' and item['reason'] == 'uncertified_read'
                                 for item in plan.coverage)
    assert {item['path'] for item in plan.coverage} >= {'config[0].name', 'config[0].access_groups[0].afi',
        'config[0].access_groups[0].acls[0].name', 'config[0].access_groups[0].acls[0].direction'}


def test_eos_gathered_blindness():
    module = json.loads((FIX / 'eos_acl_result_veos_ma1_gathered.json').read_text())
    assert all(set(item) == {'name'} for item in module['gathered'])
    assert 'access-group' in (FIX / 'eos_interfaces_section_veos_ma_before.txt').read_text()
    plan = unclaimed_plan(task(EOS, [], 'gathered'))
    assert not any(item.category == 'acl_attachment' for item in plan.obligations) and all(item['reason'] == 'unsupported_state' for item in plan.coverage if item['sequence'] == 1)


def test_slot_disagreement_is_local_to_interface():
    plan = plan_for(a3_task())
    captures = ios_captures()
    captures[f.SLOTS_READ] = captures[f.SLOTS_READ].replace(' ip access-group CV_IN in\n', '')
    sealed, fragments, _ = observe(plan, captures)
    result = deciding.reconcile(sealed, fragments)
    assert result.status == 'FAIL' and 'EVIDENCE_UNAVAILABLE' in result.codes
    assert any(item.status == 'met' and item.obligation_id == next(ob.obligation_id for ob in plan.obligations if ob.peer == 'GigabitEthernet4') for item in result.findings)
    assert any(item.status == 'failed' and item.obligation_id == next(ob.obligation_id for ob in plan.obligations if ob.peer == 'GigabitEthernet3') for item in result.findings)
    shared = f.project_slots(ib.parse_ios_blocks(captures[ib.PLATFORM_INTERFACES]))
    slots = ios_acl_attachment.parse_slots(captures[f.SLOTS_READ])
    assert category.slot_disagreements(shared, slots) == {'GigabitEthernet3'}


@pytest.mark.parametrize('platform', [IOS, EOS])
def test_catalogue_and_presence_only_preservation(platform):
    binding = bindings.get('acl_attachment', platform)
    assert all('running-config' not in admission.human_read for admission in binding.admissions)
    text = catalogue.render('acl_attachment')
    assert 'list existence is not checked' in text and 'undefined list passes all traffic' in text
    assert 'routed ports and switchports on vEOS-lab 4.36.1F' in text
    assert category.CATEGORY.preservation.health == c.Health('present', c.Equals(True))
    assert '{' not in category.describe_preservation(c.Cell())


@pytest.mark.parametrize('platform', [IOS, EOS])
@pytest.mark.parametrize('state', ['deleted', 'overridden', 'gathered', 'rendered', 'parsed'])
def test_unsupported_states(platform, state):
    plan = unclaimed_plan(task(platform, [interface('Gi3' if platform == IOS else 'Ethernet1', ipv4_in='A')], state))
    assert not any(item.category == 'acl_attachment' for item in plan.obligations)
    assert all(item['reason'] == 'unsupported_state' for item in plan.coverage if item['sequence'] == 1)


def unclaimed_plan(task_value):
    plan = planning.build_plan([task_value, bgp_task(2, 'ios-01', '10.100.0.2', '65002', '65001')],
                               HOSTVARS, preservation_enabled=False)
    assert not plan.problems, plan.problems
    return plan


def test_switchport_capture_reports_active(tmp_path, monkeypatch):
    captured = task(EOS, [interface('Ethernet2', ipv4_in='CONVERG_ACL_V4', ipv6_in='CONVERG_ACL_V6')])
    plan = plan_for(captured)
    sealed, fragments, clock = observe(plan, eos_captures('pe9s'))
    publish(tmp_path, monkeypatch, sealed, fragments, 'PASS', captured)
    assert clock.seconds >= 12
    # Both saved P-E9s summaries explicitly put Ethernet2 in activeIngressIntfs.
    for read in (f.SUMMARY4, f.SUMMARY6):
        summary = json.loads(eos_captures('pe9s')[read])
        assert any({'name': 'Ethernet2'} in item['activeIngressIntfs'] for item in summary['aclList'])


def test_shared_interface_slot_parts_do_not_pass():
    plan = plan_for(a3_task())
    captures = ios_captures()
    captures[ib.PLATFORM_INTERFACES] = captures[ib.PLATFORM_INTERFACES].replace(
        ' ipv6 traffic-filter CV6_IN in', ' ipv6 traffic-filter CV6_IN unknown-family in')
    sealed, fragments, _ = observe(plan, captures)
    result = deciding.reconcile(sealed, fragments)
    assert result.status == 'FAIL' and 'EVIDENCE_UNAVAILABLE' in result.codes
    values = {read.read_id: bindings.read_for(IOS, read.read_id, read.cell).parse(captures[read.read_id]) for read in plan.reads}
    shared = values[ib.PLATFORM_INTERFACES]
    # Keep the readable default equal so the test isolates part mapping, not disagreement.
    values[f.SLOTS_READ]['GigabitEthernet3']['ipv6_in'] = None
    facts = category.decode('ios-01', values, c.Cell(), unreadable={ib.PLATFORM_INTERFACES: shared.unreadable})
    record = next(fact for fact in facts.records if fact.subject.key == 'GigabitEthernet3')
    assert 'ipv6_in' in record.unreadable
    assert not next(fact for fact in facts.records if fact.subject.key == 'GigabitEthernet4').unreadable


@pytest.mark.parametrize('platform', [IOS, EOS])
@pytest.mark.parametrize('state', ['merged', 'replaced'])
def test_written_leaves_are_claimed(platform, state):
    task_value = a3_task(state) if platform == IOS else pe9_task(state)
    plan = plan_for(task_value)
    leaves = [item for item in plan.coverage if item.get('path')]
    assert leaves and all(item['disposition'] == 'verified' for item in leaves)
    assert all(not read.cell.dimensions for read in plan.reads)


@pytest.mark.parametrize('config', [
    [{'name': 'not-an-interface', 'access_groups': []}],
    [interface('Gi3', ipv4_in='A'), interface('GigabitEthernet3', ipv4_out='A')],
    [{'name': 'Gi3', 'access_groups': [{'afi': 'mac', 'acls': [{'name': 'A', 'direction': 'in'}]}]}],
    [{'name': 'Gi3', 'access_groups': [{'afi': 'ipv4', 'acls': [{'name': 'A', 'direction': 'sideways'}]}]}],
    [{'name': 'Gi3', 'access_groups': [{'afi': 'ipv4', 'acls': [{'name': 'A', 'direction': 'in'}, {'name': 'B', 'direction': 'in'}]}]}],
])
def test_invalid_attachment_intake(config):
    adapter = adapters.for_action('cisco.ios.ios_acl_interfaces')
    fields = adapter.extract({'state': 'merged', 'config': config})
    assert adapter.invalid_fields(fields) and not adapter.supports(fields)


def test_empty_slots_only_derived_for_replaced():
    for state in ('merged', 'replaced'):
        plan = plan_for(task(IOS, [interface('Gi4', ipv4_out='CV_IN')], state))
        assert (category.EMPTY in {item.kind for item in plan.obligations}) == (state == 'replaced')


def test_presence_preservation_through_replay(tmp_path, monkeypatch):
    captured = a3_task()
    plan = plan_for(captured, preservation=True)
    sealed, fragments, _ = observe(plan, ios_captures())
    result, _ = publish(tmp_path, monkeypatch, sealed, fragments, 'PASS', captured)
    assert 'presence only' in str(result.preservation)
    assert 'HEALTHY_AT_READ' not in str(result.preservation)


def test_replaced_eos_derives_activation_only_for_remaining_slots():
    first = pe9_task()
    second = task(EOS, [interface('Ethernet1', ipv4_in='CONVERG_ACL_V4')], 'replaced')
    second['sequence'] = 2
    plan = planning.build_plan([first, second], HOSTVARS, preservation_enabled=False)
    assert not plan.problems, plan.problems
    active = [item for item in plan.obligations if item.kind == category.ACTIVE]
    assert len(active) == 1 and active[0].expected == {'ipv4_in_active': 'active'}
    assert all(item['disposition'] == 'verified' for item in plan.coverage if item['sequence'] == 2)
    earlier = [item for item in plan.coverage if item['sequence'] == 1 and item['path']]
    surviving = {'config[0].access_groups[0].acls[0].' + leaf for leaf in ('direction', 'name')}
    assert {item['path'] for item in earlier if item['disposition'] == 'verified'} == surviving
    assert all(item['reason'] == 'superseded_by_later_task' for item in earlier if item['path'] not in surviving)
    empty = next(item for item in plan.obligations if item.kind == category.EMPTY)
    assert empty.expected == {'ipv4_out': None, 'ipv6_in': None, 'ipv6_out': None}

@pytest.mark.parametrize('phase,name,slots,status', [
    (1, 'Ethernet2', {'ipv4_in': 'CONVERG_ACL_V4', 'ipv4_out': 'CONVERG_ACL_SAME',
                      'ipv6_in': 'CONVERG_ACL_V6', 'ipv6_out': 'CONVERG_ACL_SAME'}, 'PASS'),
    (2, 'Ethernet1', {'ipv4_in': 'CONVERG_ACL_STD', 'ipv6_in': 'CONVERG_ACL_V6',
                      'ipv4_out': 'CONVERG_ACL_SAME'}, 'PASS'),
    (4, 'Ethernet2', {'ipv4_in': 'CONVERG_ACL_UNDEFINED', 'ipv6_out': 'CONVERG_ACL_UNDEF6'}, 'FAIL'),
])
def test_deployed_veos_attachment_capture(tmp_path, monkeypatch, phase, name, slots, status):
    captured = task(EOS, [interface(name, **slots)])
    plan = plan_for(captured)
    sealed, fragments, _ = observe(plan, eos_captures(f'a4_{phase}'))
    result, _ = publish(tmp_path, monkeypatch, sealed, fragments, status, captured)
    if phase == 4:
        assert 'STATE_MISMATCH' in result.codes or 'CONVERGENCE_TIMEOUT' in result.codes

def test_mixed_veos_interfaces_only_check_certified_ports():
    captured = task(EOS, [interface('Vlan104', ipv4_in='A'), interface('Et2', ipv4_in='B')])
    plan = plan_for(captured)
    assert {item.peer for item in plan.obligations} == {'Ethernet2'}
    withheld = [row for row in plan.coverage if (row['path'] or '').startswith('config[0].')]
    assert withheld and all(row['reason'] == 'uncertified_read' for row in withheld)
