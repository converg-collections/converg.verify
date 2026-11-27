"""Canonical entry lists retain nested JSON values through the real actions."""
import json
from copy import deepcopy

import pytest
from ansible.errors import AnsibleError
from ansible_collections.converg.verify.plugins.plugin_utils import artifact, deciding, spool
from ansible_collections.converg.verify.plugins.plugin_utils import contract as c
from ansible_collections.converg.verify.plugins.plugin_utils.bindings import acl_fields as af
from ansible_collections.converg.verify.plugins.plugin_utils.bindings import ios_acl
from test_deciding import action, enforce_action, seal
from test_structured_expected import IOS, publish, structured_case

CASES = [
    ('ports', {'sequence': 10, 'grant': 'permit', 'protocol': 'tcp', 'source': {'host': '192.0.2.1'},
               'destination': {'any': True, 'port_protocol': {'eq': '22'}}}, None),
    ('icmp', {'sequence': 40, 'grant': 'permit', 'protocol_options': {'icmp': {'echo': True}},
              'source': {'any': True}, 'destination': {'any': True}}, None),
    ('flags', {'sequence': 10, 'grant': 'permit', 'protocol_options': {'tcp': {'syn': True, 'ack': True}},
               'source': {'any': True}, 'destination': {'any': True}}, '10 permit tcp any any syn ack'),
    ('address', {'sequence': 10, 'grant': 'permit', 'protocol': 'ip',
                 'source': {'address': '10.70.10.0', 'wildcard_bits': '0.0.10.255'},
                 'destination': {'any': True}}, '10 permit ip 10.70.0.0 0.0.10.255 any'),
]


def canonical(ace):
    return af.json_value(af.ios_entries({'name': 'CONVERG_ACL_V4', 'acl_type': 'extended', 'aces': [ace]}, 'ipv4'))


def canonical_case(monkeypatch, ace, raw=None):
    entries = canonical(ace)
    plan, fragments = structured_case(monkeypatch, platform=IOS, entries=entries)
    if raw is not None:
        # Synthetic parser input tests the publication shape, not device certification.
        parsed = ios_acl.parse_ipv4_lists('Extended IP access list CONVERG_ACL_V4\n    ' + raw + '\n')
        fragments[0]['observations'][0]['rounds'][0]['value'] = af.json_value(parsed.value)
    return entries, plan, fragments


@pytest.mark.parametrize('name,ace,raw', CASES, ids=[case[0] for case in CASES])
def test_canonical_nested_entries_through_actions(tmp_path, monkeypatch, name, ace, raw):
    entries, plan, fragments = canonical_case(monkeypatch, ace, raw)
    field = {'ports': 'dst_ports', 'icmp': 'icmp', 'flags': 'tcp_flags', 'address': 'src'}[name]
    assert isinstance(entries[0][field], list)
    run, body = publish(tmp_path, monkeypatch, plan, fragments, 'PASS')
    assert c.values_equal(body['obligations'][0]['expected']['entries'], entries)
    assert c.values_equal(spool.read_document(run, 'plan')['obligations'][0]['expected']['entries'], entries)


BAD = [
    ('depth-four', [[[[1]]]]), ('mapping-two', [[{'x': 1}]]), ('mapping-three', [[[{'x': 1}]]]),
    ('unsafe-two', [['router bgp 65001']]), ('unsafe-three', [[['line\nbreak']]]),
    ('nonfinite-two', [[float('inf')]]), ('nonfinite-three', [[[float('nan')]]]),
]


@pytest.mark.parametrize('name,value', BAD, ids=[case[0] for case in BAD])
def test_nested_refusals_with_matching_rows(monkeypatch, name, value):
    with pytest.raises(artifact.ArtifactError):
        artifact._validate_expected({'entries': [{'nested': value}]}, 'expected')
    plan, fragments = structured_case(monkeypatch, entries=[{'nested': value}])
    body, _ = deciding.build_body_and_counts(plan, fragments)
    with pytest.raises(artifact.ArtifactError):
        artifact._validate_body(body)


@pytest.mark.parametrize('replacement', [23, True], ids=['edited-leaf', 'bool-for-int'])
def test_nested_edit_refused_by_enforce(tmp_path, monkeypatch, replacement):
    _, plan, fragments = canonical_case(monkeypatch, CASES[0][1])
    run, _ = publish(tmp_path, monkeypatch, plan, fragments, 'PASS')
    path = run.path / 'plan.json'
    stored = json.loads(path.read_text())
    stored['obligations'][0]['expected']['entries'][0]['dst_ports'][1][0] = replacement
    path.write_text(json.dumps(stored))
    with pytest.raises(AnsibleError, match='INTEGRITY_FAILED'):
        action(enforce_action, monkeypatch).run()


@pytest.mark.parametrize('location', ['expected', 'rows'])
@pytest.mark.parametrize('replacement', [2, True], ids=['edited-leaf', 'bool-for-int'])
def test_nested_row_rebuild_is_type_strict(monkeypatch, location, replacement):
    # A value of 1 makes bool/int equality a real trap, even after a digest is rebuilt.
    ace = deepcopy(CASES[0][1])
    ace['destination']['port_protocol']['eq'] = '1'
    _, plan, fragments = canonical_case(monkeypatch, ace)
    body, _ = deciding.build_body_and_counts(plan, fragments)
    item = body['obligations'][0]
    if location == 'expected':
        item['expected']['entries'][0]['dst_ports'][1][0] = replacement
    else:
        item['rows'][0]['expected']['items'][0]['items']['dst_ports']['items'][1]['items'][0] = replacement
    with pytest.raises(artifact.ArtifactError, match='altered obligation rows'):
        artifact._validate_body(body)
    altered = seal({**plan, 'obligations': body['obligations']})
    replay = deciding.reconcile(altered, [{**fragment, 'plan_digest': altered['digest']} for fragment in fragments])
    assert 'INTEGRITY_FAILED' in replay.codes
    # The verdict's own row check names the damaged claim, behind the obligations comparison.
    finding = next(found for found in replay.findings if found.obligation_id == item['obligation_id'])
    assert (finding.code, finding.detail) == (
        'INTEGRITY_FAILED', 'sealed obligation rows differ from the admitted derivation'), finding


def test_three_lists_remain_admitted_with_matching_rows(monkeypatch):
    plan, fragments = structured_case(monkeypatch, entries=[{'nested': [[[None, True, 1, 1.5, 'safe']]]}])
    body, _ = deciding.build_body_and_counts(plan, fragments)
    artifact._validate_body(body)


def test_canonical_vlan_and_remarks_are_valid_entry_values():
    vlan = af.json_value(af.eos_entries({'name': 'A', 'aces': [
        {'grant': 'permit', 'vlan': '55 0xE2', 'protocol': 'icmpv6',
         'source': {'any': True}, 'destination': {'any': True}}]}, 'ipv6'))
    assert vlan[0]['vlan'] == [False, 55, 226]
    remarks = canonical({'sequence': 10, 'remarks': ['claimed remark']})
    assert remarks[0]['remarks'] == [af.remark_digest('claimed remark')]
    artifact._validate_expected({'entries': vlan + remarks}, 'expected')
