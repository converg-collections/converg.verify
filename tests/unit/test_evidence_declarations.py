"""Evidence publication follows the declarations used by real reconciliation."""
import json
from copy import deepcopy
from dataclasses import replace

import pytest
from ansible_collections.converg.verify.plugins.plugin_utils import (
    artifact,
    bindings,
    categories,
    deciding,
    spool,
)
from ansible_collections.converg.verify.plugins.plugin_utils.bindings import ios_bgp
from ansible_collections.converg.verify.plugins.plugin_utils.categories import bgp
from ansible_collections.converg.verify.plugins.plugin_utils.records import Obligation
from ospf_set_gate import EOS, IOS, raw, reconcile
from test_artifact import a_body
from test_deciding import action, decided_run, enforce_action
from test_scoped_pass import hsrp_category  # noqa: F401


@pytest.fixture(autouse=True)
def clean_spool():
    spool.close_run()
    spool.clear_capture_failure()
    yield
    spool.close_run()
    spool.clear_capture_failure()


def ospf_evidence(monkeypatch, platform):
    interface, local, peer = (
        ('GigabitEthernet5', 'ios_ospf_interface_loopback_drother.txt', 'ios_ospf_neighbor_detail_2way_drother.txt')
        if platform == IOS else
        ('Ethernet4', 'eos_ospf_interface_loopback_dr.json', 'eos_ospf_neighbor_detail_bdr_drother.json'))
    decision, plan, observed = reconcile(monkeypatch, platform, [interface], raw(local), [raw(peer)] * 3,
                                         preservation=True)
    sealed = {**plan.to_dict(), 'digest': plan.digest()}
    fragments = [{'device': plan.devices[0], 'plan_digest': plan.digest(),
                  'observations': [observation.to_dict() for observation in observed]}]
    body, _ = deciding.build_body_and_counts(sealed, fragments)
    return decision, body, sealed, fragments


@pytest.mark.parametrize('platform', [IOS, EOS])
def test_ospf_preservation_publishes_and_enforces(monkeypatch, tmp_path, platform):
    decision, body, plan, fragments = ospf_evidence(monkeypatch, platform)
    assert decision.status == 'PASS' and decision.preservation['findings']
    written = artifact.write(tmp_path, 'ospf', decision, body, {})
    assert json.loads(written.path.read_text())['preservation'] == decision.preservation
    assert artifact.recomputed_result(decision, body)['preservation'] == decision.preservation
    run = decided_run(tmp_path, monkeypatch, plan, fragments)
    assert spool.read_document(run, 'verdict')['status'] == 'PASS'
    assert action(enforce_action, monkeypatch).run()['converg_status'] == 'PASS'


def test_unknown_obligation_kind_is_refused():
    body = a_body()
    body['obligations'][0]['kind'] = 'unregistered.kind'
    with pytest.raises(artifact.ArtifactError, match='not a supported obligation'):
        artifact._validate_body(body)


@pytest.mark.parametrize('category,key', [('bgp', 'GigabitEthernet2'), ('ospf', '10.100.0.2')])
def test_obligation_key_uses_its_category_domain(monkeypatch, category, key):
    if category == 'ospf':
        _, body, _, _ = ospf_evidence(monkeypatch, IOS)
    else:
        body = a_body()
    item = body['obligations'][0]
    item['peer'] = key
    item['rows'] = [row.to_dict() for row in categories.get(category).rows(Obligation(**item))]
    with pytest.raises(artifact.ArtifactError, match='key domain'):
        artifact._validate_body(body)


def test_assertion_subject_key_uses_its_category_domain():
    body = a_body()
    body['intent'][0]['subject']['key'] = 'GigabitEthernet2'
    with pytest.raises(artifact.ArtifactError, match='key domain'):
        artifact._validate_body(body)


def test_read_requires_schema_at_registration():
    binding = replace(ios_bgp.BINDING, reads=(replace(ios_bgp.READS[0], schema=None),))
    with pytest.raises(ValueError, match='needs a declared evidence schema'):
        bindings._check_kind_reads({'bgp': bgp.CATEGORY}, {('bgp', binding.platform): binding})


def test_read_command_must_equal_its_declaration():
    body = a_body()
    body['reads'][0]['command'] = 'show something else'
    with pytest.raises(artifact.ArtifactError, match='command differs'):
        artifact._validate_body(body)


def test_declared_configuration_read_admits_only_keys(monkeypatch, tmp_path):
    def schema(value):
        if not isinstance(value, dict) or set(value) != {'keys'} or not isinstance(value['keys'], list):
            raise ValueError('configuration schema admits only keys')
        if not all(bgp.CATEGORY.key_domain(key) for key in value['keys']):
            raise ValueError('invalid subject key')

    declared = replace(ios_bgp.READS[0], command='show running-config | section bgp', schema=schema)
    binding = replace(ios_bgp.BINDING, reads=(declared,))
    monkeypatch.setitem(bindings.REGISTRY, ('bgp', binding.platform), binding)
    monkeypatch.setitem(bindings._READ_REGISTRY, (binding.platform, declared.read_id, declared.cell), declared)
    body = a_body()
    body['reads'] = body['reads'][:1]
    body['reads'][0]['command'] = declared.command
    body['intent'] = body['obligations'] = []
    body['observations'] = body['observations'][:1]
    acquisition = body['observations'][0]['rounds'][0]
    acquisition['value'] = {'keys': ['10.100.0.2']}
    assert artifact._validate_body(body) == (IOS,)
    acquisition['value']['raw_config'] = 'router bgp 65001'
    with pytest.raises(artifact.ArtifactError, match='admits only keys'):
        artifact._validate_body(body)


def test_legacy_intent_is_refused():
    body = a_body()
    body['intent'] = [{'device': 'ios-01', 'peer': '10.100.0.2', 'local_as': 65001,
                       'remote_as': 65002, 'present': True, 'enabled': True,
                       'ipv4_unicast': True, 'sources': [1]}]
    with pytest.raises(artifact.ArtifactError, match='AssertionSet'):
        artifact._validate_body(body)


@pytest.mark.parametrize('field', ['cell', 'category', 'rows'])
def test_obligation_requires_sealed_declarations(field):
    body = a_body()
    body['obligations'][0].pop(field)
    with pytest.raises(artifact.ArtifactError, match='invalid fields'):
        artifact._validate_body(body)


def test_empty_rows_cannot_bypass_declared_meaning():
    body = a_body()
    body['obligations'][0]['rows'] = []
    with pytest.raises(artifact.ArtifactError, match='altered obligation rows'):
        artifact._validate_body(body)


def test_finding_cell_fields_follow_its_category(monkeypatch):
    decision, _, _, _ = ospf_evidence(monkeypatch, EOS)
    report = deepcopy(decision.preservation)
    report['findings'][0]['afi'] = 'ipv4'
    with pytest.raises(artifact.ArtifactError):
        artifact._validate_decision(replace(decision, preservation=report))


@pytest.mark.parametrize('value', ['router bgp 65001', 'Idle\nsecret', {'raw': 'Idle'}])
def test_raw_state_is_safe_text(value):
    body = a_body()
    body['observations'][0]['rounds'][0]['value']['neighbors']['10.100.0.2']['raw_state'] = value
    with pytest.raises(artifact.ArtifactError, match='safe evidence text'):
        artifact._validate_body(body)


@pytest.mark.parametrize('value', [[], {'bad': [[]]}, {'bad': {}}, {'bad': float('inf')}, {'bad key': 1},
                                   {'bad': 'router bgp 65001'}])
def test_expected_is_safe_json_scalars(value):
    with pytest.raises(artifact.ArtifactError):
        artifact._validate_expected(value, 'expected')


@pytest.mark.parametrize('damage', ['summary-extra', 'summary-type', 'neighbors-type', 'neighbor-extra',
    'neighbor-missing', 'neighbor-type', 'key', 'state', 'asn-bool', 'asn-small', 'asn-large',
    'prefixes-small', 'idle-prefixes'])
def test_declared_bgp_schema_keeps_existing_refusals(damage):
    body = a_body()
    value = body['observations'][0]['rounds'][0]['value']
    peer = value['neighbors']['10.100.0.2']
    if damage == 'summary-extra':
        value['extra'] = True
    elif damage == 'summary-type':
        body['observations'][0]['rounds'][0]['value'] = []
    elif damage == 'neighbors-type':
        value['neighbors'] = []
    elif damage == 'neighbor-extra':
        peer['extra'] = True
    elif damage == 'neighbor-missing':
        peer.pop('remote_as')
    elif damage == 'neighbor-type':
        value['neighbors']['10.100.0.2'] = []
    elif damage == 'key':
        value['neighbors']['GigabitEthernet2'] = value['neighbors'].pop('10.100.0.2')
    elif damage == 'state':
        peer['state'] = 'NewState'
        peer['prefixes'] = None
    elif damage == 'asn-bool':
        peer['remote_as'] = True
    elif damage == 'asn-small':
        peer['remote_as'] = 0
    elif damage == 'asn-large':
        peer['remote_as'] = 2**32
    elif damage == 'prefixes-small':
        peer['prefixes'] = -1
    else:
        peer['state'] = 'Idle'
    with pytest.raises(artifact.ArtifactError):
        artifact._validate_body(body)


@pytest.mark.parametrize('location', ['summary', 'neighbor', 'neighbors'])
def test_declared_bgp_schema_rejects_nonobjects(location):
    body = a_body()
    value = body['observations'][0]['rounds'][0]['value']
    if location == 'summary':
        body['observations'][0]['rounds'][0]['value'] = []
    elif location == 'neighbor':
        value['neighbors']['10.100.0.2'] = []
    else:
        value['neighbors'] = []
    with pytest.raises(artifact.ArtifactError, match='must be an object'):
        artifact._validate_body(body)


@pytest.mark.parametrize('damage', ['local-as', 'prefixes'])
def test_declared_bgp_numbers_are_validated_at_each_location(damage):
    body = a_body()
    value = body['observations'][0]['rounds'][0]['value']
    if damage == 'local-as':
        value['local_as'] = 0
    else:
        value['neighbors']['10.100.0.2']['prefixes'] = -1
    with pytest.raises(artifact.ArtifactError, match='integer of at least'):
        artifact._validate_body(body)


@pytest.mark.parametrize('expected', [{'remote_as': 65002, 'extra': 1}, {'remote_as': 65002, 'local_as': 0}])
def test_bgp_expected_envelope_keeps_its_declared_fields_and_domains(expected):
    body = a_body()
    body['obligations'][0]['expected'] = expected
    with pytest.raises(artifact.ArtifactError, match='BGP expectation'):
        artifact._validate_body(body)


@pytest.mark.parametrize('damage', ['mapping', 'key', 'record', 'extra', 'domain'])
def test_ospf_acquisition_schema_rejects_undeclared_shapes(monkeypatch, damage):
    _, body, _, _ = ospf_evidence(monkeypatch, IOS)
    acquisition = body['observations'][0]['rounds'][0]
    value = acquisition['value']
    key = next(iter(value))
    if damage == 'mapping':
        acquisition['value'] = []
        message = 'must be a mapping'
    elif damage == 'key':
        value['invalid interface key'] = value.pop(key)
        message = 'invalid OSPF record'
    elif damage == 'record':
        value[key] = []
        message = 'invalid OSPF record'
    elif damage == 'extra':
        value[key]['raw_configuration'] = 'router ospf 1'
        message = 'undeclared OSPF field'
    else:
        value[key]['local_role'] = 'NEWROLE'
        message = 'invalid OSPF field local_role'
    with pytest.raises(artifact.ArtifactError, match=message):
        artifact._validate_body(body)


@pytest.mark.usefixtures('hsrp_category')
@pytest.mark.parametrize('value', [[], {'extra': True}, {'groups': []},
                                   {'groups': {'bad': True}}, {'groups': {'1': 'active'}}])
def test_hsrp_schema_is_closed(value):
    read = bindings.declared_read(IOS, 'hsrp.groups')
    with pytest.raises(ValueError, match='invalid HSRP groups'):
        read.schema(value)


@pytest.mark.usefixtures('hsrp_category')
def test_registered_kind_must_belong_to_obligation_category():
    from test_scoped_pass import hsrp_inputs
    items, _ = hsrp_inputs(categories.get('hsrp'))
    item = items[0].to_dict()
    item['kind'] = 'bgp.session.established'
    with pytest.raises(artifact.ArtifactError, match='declares no claim kind'):
        artifact._validate_obligation(item, 0, {(item['device'], read) for read in item['reads']})



def test_category_free_subject_key_still_uses_its_cell_domain():
    with pytest.raises(artifact.ArtifactError, match='cell key domain'):
        artifact._key_for_cell('GigabitEthernet2', bgp.CELL, 'subject')


def test_unresolved_finding_cannot_mix_category_dimensions(monkeypatch):
    ospf_evidence(monkeypatch, IOS)
    with pytest.raises(artifact.ArtifactError, match='invalid dimensions'):
        artifact._finding_dimensions({'category': None, 'vrf': 'default', 'afi': 'ipv4', 'process': '1'})
