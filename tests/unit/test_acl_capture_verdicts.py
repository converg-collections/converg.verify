"""Device module outcomes judged by registered ACL rows."""
import csv
import json

import pytest
from ansible_collections.converg.verify.plugins.plugin_utils import artifact, deciding, planning
from ansible_collections.converg.verify.plugins.plugin_utils.bindings import acl_fields as f
from test_acl_category import (
    EOS,
    FIXTURES,
    IOS,
    clean_spool,
    deny,
    permit,
    plan_for,
    retained,
    task,
)
from test_seal_logic import HOSTVARS
from test_structured_expected import publish

__all__ = ['clean_spool']


def ports(number, protocol='tcp'):
    return {'grant': 'permit', 'protocol': protocol, 'source': {'any': True},
            'destination': {'any': True, 'port_protocol': {'eq': str(number)}}}


@pytest.mark.parametrize('capture,name,aces,state,status,platform', [
    ('ios_acl_ipv4_m1a.txt', 'CONVERG_ACL_M1', [ports(8080), ports(8081)], 'merged', 'PASS', IOS),
    ('ios_acl_ipv4_m1b.txt', 'CONVERG_ACL_M1', [ports(8080), ports(8081)], 'merged', 'PASS', IOS),
    ('ios_acl_ipv4_m5.txt', 'CONVERG_ACL_V4',
     [{**permit(), 'destination': {'any': True, 'port_protocol': {'eq': '22'}}}, deny(), ports(53, 'udp')], 'replaced', 'PASS', IOS),
    ('eos_acl_ipv4_veos_m2_after.json', 'CONVERG_ACL_ORD',
     [{'grant': 'permit', 'protocol': 'ip', 'source': {'subnet_address': '192.0.2.0/24'}, 'destination': {'any': True}},
      {'grant': 'deny', 'protocol': 'ip', 'source': {'host': '192.0.2.1'}, 'destination': {'any': True}}], 'replaced', 'FAIL', EOS),
    ('eos_acl_ipv4_veos_m3_after.json', 'CONVERG_ACL_V4', [{**permit(20), 'log': True}], 'merged', 'FAIL', EOS),
])
def test_module_capture_rows(tmp_path, monkeypatch, capture, name, aces, state, status, platform):
    raw_task = task(platform, aces, name=name, state=state)
    plan = plan_for(raw_task)
    sealed, fragments = retained(plan, {f.LIST: (FIXTURES / capture).read_text(), f.CONFIG: ''})
    publish(tmp_path, monkeypatch, sealed, fragments, status, records=[raw_task])


@pytest.mark.parametrize('change', ['extra_field', 'extra_entry', 'wrong_sequence', 'correct_sequence'])
def test_exact_unsequenced_rejects_extra_fields_and_entries(tmp_path, monkeypatch, change):
    aces = [{**permit(), 'destination': {'any': True, 'port_protocol': {'eq': '22'}}}, deny(), ports(53, 'udp')]
    raw = (FIXTURES / 'ios_acl_ipv4_m5.txt').read_text()
    if change == 'extra_field':
        raw = raw.replace('10 permit tcp host 192.0.2.1 any eq 22', '10 permit tcp host 192.0.2.1 any eq 22 log')
    elif change == 'extra_entry':
        raw = raw.replace('30 permit udp any any eq domain', '30 permit udp any any eq domain\n    40 deny ip any any')
    else:
        aces[0]['sequence'] = 10 if change == 'correct_sequence' else 99
    raw_task = task(IOS, aces, name='CONVERG_ACL_V4', state='replaced')
    plan = plan_for(raw_task)
    sealed, fragments = retained(plan, {f.LIST: raw, f.CONFIG: ''})
    publish(tmp_path, monkeypatch, sealed, fragments, 'PASS' if change == 'correct_sequence' else 'FAIL', records=[raw_task])


@pytest.mark.parametrize('case,code', [('m3', 'AUTOMATION_FAILED'), ('m4', 'NO_VERIFIABLE_INTENT')])
def test_recorded_task_failure_and_deletion_are_not_entry_success(tmp_path, case, code):
    raw = task(EOS, [permit(20)], state='merged' if case == 'm3' else 'deleted')
    result = json.loads((FIXTURES / ('eos_acl_result_veos_m3_run1.json' if case == 'm3'
                                  else 'eos_acl_result_veos_m4_deleted.json')).read_text())
    raw['failed'] = result.get('failed', False)
    plan = planning.build_plan([raw], HOSTVARS, preservation_enabled=False)
    plan.run_id, plan.observation_started_at = case, 0
    sealed = json.loads(json.dumps({**plan.to_dict(), 'digest': plan.digest()}))
    outcome = deciding.reconcile(sealed, [])
    assert outcome.status == 'FAIL' and code in outcome.codes, outcome.summary
    body, _ = deciding.build_body_and_counts(sealed, [])
    artifact.write(tmp_path, case, outcome, body, {})
    assert artifact.recomputed_result(outcome, body)['status'] == 'FAIL'
    if case == 'm4':
        assert plan.coverage[0]['reason'] == 'unsupported_state' and not plan.obligations


def table(name):
    return list(csv.DictReader((FIXTURES / name).read_text().splitlines(), delimiter='\t'))


@pytest.mark.parametrize('afi,kind,name', [
    ('ipv4', 'tcp', 'CV_NUM_TCP'), ('ipv4', 'udp', 'CV_NUM_UDP'),
    ('ipv4', 'icmp', 'CV_NUM_ICMP'), ('ipv6', 'icmp6', 'CV_NUM_ICMP6'),
    ('ipv4', 'proto', 'CV_NUM_PROTO'), ('ipv6', 'proto6', 'CV_NUM_PROTO6'),
])
def test_numeric_name_captures_publish_exact_entries(tmp_path, monkeypatch, afi, kind, name):
    if kind in ('tcp', 'udp'):
        aces = [ports(int(row['number']), kind) for row in table(f'eos_acl_names_{kind}.tsv')]
    elif kind in ('icmp', 'icmp6'):
        aces = []
        for row in table('eos_acl_names_icmp.tsv' if afi == 'ipv4' else 'eos_acl_names_icmpv6.tsv'):
            detail = {'message_type': int(row['type'])}
            if row['code'] != 'any':
                detail['message_code'] = int(row['code'])
            aces.append({'grant': 'permit', 'protocol': 'icmp' if afi == 'ipv4' else 'icmpv6',
                         'source': {'any': True}, 'destination': {'any': True},
                         'protocol_options': {'icmp' if afi == 'ipv4' else 'icmpv6': detail}})
    else:
        aces = [{'grant': 'permit', 'protocol': row['number'], 'source': {'any': True}, 'destination': {'any': True}}
                for row in table('eos_acl_names_protocols.tsv') if row['afi'] == afi]
    raw_task = task(EOS, aces, name=name, afi=afi, state='replaced')
    plan = plan_for(raw_task)
    capture = f'eos_acl_{afi}_veos_pe6n_num_{kind}.json'
    sealed, fragments = retained(plan, {f.LIST: (FIXTURES / capture).read_text()})
    publish(tmp_path, monkeypatch, sealed, fragments, 'PASS', records=[raw_task])
