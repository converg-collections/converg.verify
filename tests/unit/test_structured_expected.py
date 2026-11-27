"""Structured obligations retain their meaning through publication and replay."""
import json
from collections.abc import Mapping
from copy import deepcopy
from dataclasses import replace
from pathlib import Path

import pytest
from ansible.errors import AnsibleError
from ansible_collections.converg.verify.plugins.plugin_utils import (
    artifact,
    bindings,
    categories,
    deciding,
    obligations,
    packs,
    planning,
    spool,
)
from ansible_collections.converg.verify.plugins.plugin_utils import contract as c
from ansible_collections.converg.verify.plugins.plugin_utils.bindings import (
    eos_acl,
    ios_acl,
    ios_lag,
)
from ansible_collections.converg.verify.plugins.plugin_utils.categories import bgp
from ansible_collections.converg.verify.plugins.plugin_utils.records import (
    Acquisition,
    Obligation,
    Observation,
)
from read_fixtures import timing
from test_deciding import action, decided_run, enforce_action
from test_seal_logic import HOSTVARS, bgp_task

IOS, EOS = 'cisco.ios.ios', 'arista.eos.eos'
FIXTURES = Path(__file__).parent / 'fixtures'


@pytest.fixture(autouse=True)
def clean_spool():
    spool.close_run()
    spool.clear_capture_failure()
    yield
    spool.close_run()
    spool.clear_capture_failure()


@pytest.mark.parametrize('value', [
    {}, {'value': None}, {'value': ''}, {'value': True}, {'value': 1}, {'value': -1.5},
    {'value': []}, {'value': [None, '', False, 1, 1.5]},
    {'value': [{'seq': [1]}]}, {'value': [{'seq': [[[None, '', False, 1, 1.5]]]}]},
    {'value': [{}]}, {'value': [{'seq': 1, 'active': True, 'text': '', 'none': None, 'rate': 1.5}]},
])
def test_expected_shapes(value):
    artifact._validate_expected(value, 'expected')


@pytest.mark.parametrize('value', [
    [], {'value': {}}, {'value': ()}, {'value': set()}, {'value': object()},
    {'value': [[1]]}, {'value': [{'seq': {'value': 1}}]},
    {'value': [1, {}]}, {'value': [{}, 1]}, {'value': [{1: 'bad'}]}, {'bad key': [1]},
    {'value': float('nan')}, {'value': [float('inf')]}, {'value': [{'seq': float('-inf')}]},
    {'value': ['router bgp 65001']}, {'value': [{'text': 'router bgp 65001'}]},
    {'value': ['line\nbreak']}, {'value': [{'text': '{unsafe}'}]}, {'value': ['x' * 1025]},
])
def test_expected_refusals(value):
    with pytest.raises(artifact.ArtifactError):
        artifact._validate_expected(value, 'expected')


def text_key(value):
    return isinstance(value, str) and bool(value)


def structured_case(monkeypatch, *, platform=IOS, entries=None, name='CONVERG_ACL_V4', exact=False, lag=False):
    """Use the prototype declarations with real lists and the committed device parsers."""
    field, category_name = ('members', 'lag') if lag else ('entries', 'acl')
    cell = c.Cell(()) if lag else c.Cell((('afi', 'ipv4'),))
    read_id = 'lag.summary' if lag else 'acl.list'
    fields = (c.FactField('key', c.Role.KEY, text_key),
              c.FactField('present', c.Role.CONFIG, lambda value: value is True),
              c.FactField(field, c.Role.CONFIG, lambda value: isinstance(value, (list, tuple))))

    def rows(item):
        expected = (c.OrderedEquals(tuple(item.expected[field])) if exact or lag
                    else c.OrderedSubsequence(tuple(item.expected[field]), partial=True))
        return (c.Row(item.subject, field, expected, c.Polarity.ASSERTED, 'point', 'point', f'{read_id} / {field}'),)

    def decode(device, values, cell, *, unreadable):
        value = values[read_id]
        records = ({key: {'members': sorted(member for member, data in value['members'].items() if data['bundle'] == key)}
                    for key in {data['bundle'] for data in value['members'].values()}} if lag else value)
        return c.FamilyFacts(tuple(c.FactRecord(c.SubjectKey(device, cell, key), fields,
            {'key': key, 'present': True, field: list(data[field])}) for key, data in records.items()))

    category = replace(bgp.CATEGORY, name=category_name, cells=() if lag else ('afi',), fields=fields,
        decode=decode, rows=rows, key_domain=text_key, describe=lambda cell: 'bundle members' if lag else 'access lists', kinds=(c.ClaimKind(f'{category_name}.{field}', (read_id,), False),),
        preservation=c.PreservationSpec(c.Health('present', c.Equals(True)), None, lambda cell, count=None: 'presence only'))
    device_parser = ios_lag.parse_summary if lag else (ios_acl.parse_ipv4_lists if platform == IOS else eos_acl.parse_ipv4_lists)

    def parser(text):
        parsed = device_parser(text)
        if lag:
            return parsed
        # Normalize diagnostic sequence keys to their JSON representation.
        value = parsed.value if isinstance(parsed, c.ParseResult) else parsed
        value = {key: {**data, **{name: {str(seq): entry for seq, entry in data[name].items()}
                 for name in ('raw', 'hits', 'time_range_state') if isinstance(data.get(name), Mapping)}}
                 for key, data in value.items()}
        return c.ParseResult(value, parsed.unreadable) if isinstance(parsed, c.ParseResult) else value

    command = 'show etherchannel summary' if lag else ('show ip access-lists' if platform == IOS else 'show ip access-lists | json')
    read = c.Read(read_id, cell, command, parser, True, key_domain=text_key,
                  schema=lambda value: None if isinstance(value, Mapping) else (_ for _ in ()).throw(ValueError('not a mapping')), enumerates=True)
    binding = c.Binding(category_name, platform, (read,), (), {})
    monkeypatch.setitem(categories.REGISTRY, category_name, category)
    monkeypatch.setitem(bindings.REGISTRY, (category_name, platform), binding)
    monkeypatch.setitem(bindings._READ_REGISTRY, (platform, read_id, read.cell), read)
    device = 'ios-01' if platform == IOS else 'eos-01'
    item = Obligation('0000000000000003', device, f'{category_name}.{field}', name, {field: entries}, cell=cell, category=category_name)
    item = replace(item, rows=rows(item))
    monkeypatch.setattr(obligations, 'derive', lambda intents: [item])
    task = bgp_task(1, device, '10.100.0.2' if platform == IOS else '10.100.0.1',
                    '65002' if platform == IOS else '65001', '65001' if platform == IOS else '65002')
    plan = planning.build_plan([task], HOSTVARS, preservation_enabled=False)
    plan.run_id, plan.observation_started_at = 'structured-expected', 0
    assert not plan.problems
    capture = ('ios_etherchannel_summary_bndl_susp.txt' if lag else
               'ios_acl_ipv4_pi6.txt' if platform == IOS else 'eos_acl_ipv4_veos_pe1.json')
    pack = packs.for_platform(platform)
    observed = Observation(plan.reads[0].read, device, pack.name, pack.version,
                           (Acquisition(0, parser((FIXTURES / capture).read_text()), timing(20, 20.1)),))
    sealed = {**plan.to_dict(), 'digest': plan.digest()}
    fragments = [{'device': device, 'plan_digest': plan.digest(), 'observations': [observed.to_dict()]}]
    return sealed, fragments


PERMIT = {'kind': 'entry', 'action': 'permit', 'protocol': 6, 'src': '192.0.2.1/32', 'dst': 'any'}
DENY = {'kind': 'entry', 'action': 'deny', 'protocol': 'any', 'src': '198.51.100.0/24', 'dst': 'any'}


def publish(tmp_path, monkeypatch, plan, fragments, status):
    result = deciding.reconcile(plan, fragments)
    assert result.status == status, (result.codes, result.summary)
    body, _ = deciding.build_body_and_counts(plan, fragments)
    written = artifact.write(tmp_path / 'written', plan['run_id'], result, body, {})
    assert written.path.is_file()
    replay = artifact.recomputed_result(result, body)
    assert replay['status'] == status
    assert json.loads(written.path.read_text())['findings'] == [item.to_dict() for item in result.findings]
    run = decided_run(tmp_path, monkeypatch, plan, fragments)
    public = spool.read_document(run, 'verdict')
    assert public['status'] == status
    reconciled = []
    reconcile = deciding.reconcile

    def track_reconcile(*args, **kwargs):
        replayed = reconcile(*args, **kwargs)
        reconciled.append(replayed)
        return replayed

    monkeypatch.setattr(deciding, 'reconcile', track_reconcile)
    assert action(enforce_action, monkeypatch, args={'mode': 'audit'}).run()['converg_status'] == status
    assert len(reconciled) == (1 if status == 'PASS' else 0)
    sealed, retained, problems = deciding.load_evidence(run)
    assert not problems
    replayed = deciding.reconcile(sealed, retained, run_id=run.token)
    assert replayed.status == status
    assert [entry.to_dict() for entry in replayed.findings] == [entry.to_dict() for entry in result.findings]
    if status == 'PASS':
        assert action(enforce_action, monkeypatch).run()['converg_status'] == status
    else:
        with pytest.raises(AnsibleError, match='STATE_MISMATCH'):
            action(enforce_action, monkeypatch).run()
    return run, body


@pytest.mark.parametrize('platform,name,entries,exact,status', [
    (IOS, 'CONVERG_ACL_V4', [PERMIT, DENY], False, 'PASS'),
    (IOS, 'CONVERG_ACL_V4', [DENY, PERMIT], False, 'FAIL'),
    (IOS, 'CONVERG_ACL_V4', [{**PERMIT, 'seq': 10}], False, 'PASS'),
    (IOS, 'CONVERG_ACL_V4', [{**PERMIT, 'seq': 99}], False, 'FAIL'),
    (IOS, 'CONVERG_ACL_NONE', [PERMIT], False, 'FAIL'),
    (EOS, 'CONVERG_ACL_V4', [{**PERMIT, 'seq': 20}, {**DENY, 'seq': 30}], False, 'PASS'),
    (EOS, 'CONVERG_ACL_V4', [{**DENY, 'seq': 30}, {**PERMIT, 'seq': 20}], False, 'FAIL'),
    (EOS, 'CONVERG_ACL_V4', [{**PERMIT, 'seq': 20}], True, 'FAIL'),
])
def test_acl_prototype_through_actions(tmp_path, monkeypatch, platform, name, entries, exact, status):
    plan, fragments = structured_case(monkeypatch, platform=platform, entries=entries, name=name, exact=exact)
    run, body = publish(tmp_path, monkeypatch, plan, fragments, status)
    stored = spool.read_document(run, 'plan')['obligations'][0]
    assert c.values_equal(stored['expected'], {'entries': entries})
    assert c.values_equal(Obligation(**stored).to_dict(), stored)
    assert c.values_equal(body['obligations'][0]['expected'], stored['expected'])


def test_lag_members_through_actions(tmp_path, monkeypatch):
    members = ['GigabitEthernet3', 'GigabitEthernet4']
    plan, fragments = structured_case(monkeypatch, entries=members, name='Port-channel5', lag=True)
    _, body = publish(tmp_path, monkeypatch, plan, fragments, 'PASS')
    assert c.values_equal(body['obligations'][0]['expected'], {'members': members})


@pytest.mark.parametrize('damage', ['leaf', 'order', 'nested', 'bool'])
def test_edited_expected_refused_by_enforce(tmp_path, monkeypatch, damage):
    plan, fragments = structured_case(monkeypatch, entries=[PERMIT, DENY])
    run, _ = publish(tmp_path, monkeypatch, plan, fragments, 'PASS')
    path = run.path / 'plan.json'
    stored = json.loads(path.read_text())
    entries = stored['obligations'][0]['expected']['entries']
    if damage == 'order':
        entries.reverse()
    else:
        entries[0]['protocol'] = {'leaf': 7, 'nested': {'number': 6}, 'bool': True}[damage]
    path.write_text(json.dumps(stored))
    with pytest.raises(AnsibleError, match='INTEGRITY_FAILED'):
        action(enforce_action, monkeypatch).run()


@pytest.mark.parametrize('location', ['expected', 'rows'])
def test_rebuilt_rows_compare_leaf_types(tmp_path, monkeypatch, location):
    # Python regards 1 and True as equal, including inside dataclasses.
    plan, fragments = structured_case(monkeypatch, entries=[{**PERMIT, 'protocol': 1}])
    body, _ = deciding.build_body_and_counts(plan, fragments)
    damaged = deepcopy(body)
    item = damaged['obligations'][0]
    if location == 'expected':
        item['expected']['entries'][0]['protocol'] = True
    else:
        item['rows'][0]['expected']['items'][0]['items']['protocol'] = True
    with pytest.raises(artifact.ArtifactError, match='altered obligation rows'):
        artifact._validate_body(damaged)
    altered_plan = {**plan, 'obligations': damaged['obligations']}
    # Reconcile through the normal sealing helper so this tests derivation, not a stale digest.
    from test_deciding import seal
    altered_plan = seal(altered_plan)
    altered_fragments = [{**fragment, 'plan_digest': altered_plan['digest']} for fragment in fragments]
    result = deciding.reconcile(altered_plan, altered_fragments)
    assert 'INTEGRITY_FAILED' in result.codes
    # The verdict's own row check names the damaged claim, behind the obligations comparison.
    finding = next(found for found in result.findings if found.obligation_id == item['obligation_id'])
    assert (finding.code, finding.detail) == (
        'INTEGRITY_FAILED', 'sealed obligation rows differ from the admitted derivation'), finding


@pytest.mark.parametrize('damage', ['leaf', 'order', 'nested'])
def test_stored_expected_must_match_rows(monkeypatch, damage):
    plan, fragments = structured_case(monkeypatch, entries=[PERMIT, DENY])
    body, _ = deciding.build_body_and_counts(plan, fragments)
    entries = body['obligations'][0]['expected']['entries']
    if damage == 'order':
        entries.reverse()
    else:
        entries[0]['protocol'] = {'leaf': 7, 'nested': {'number': 6}}[damage]
    with pytest.raises(artifact.ArtifactError, match='altered obligation rows'):
        artifact._validate_body(body)


def test_nested_expectation_refused_even_with_matching_rows(monkeypatch):
    plan, fragments = structured_case(monkeypatch, entries=[{**PERMIT, 'protocol': {'number': 6}}])
    body, _ = deciding.build_body_and_counts(plan, fragments)
    with pytest.raises(artifact.ArtifactError, match='JSON scalar'):
        artifact._validate_body(body)


def test_structured_obligation_can_be_rebuilt_without_aliases():
    expected = {'entries': [{'seq': 1, 'permit': True}]}
    item = Obligation('0000000000000003', 'ios-01', 'acl.entries', 'ACL', expected,
                      cell=c.Cell((('afi', 'ipv4'),)), category='acl')
    expected['entries'][0]['seq'] = 9
    rebuilt = replace(item, reads=('0000000000000004',))
    assert c.values_equal(rebuilt.to_dict()['expected'], {'entries': [{'seq': 1, 'permit': True}]})
    with pytest.raises(TypeError):
        rebuilt.expected['entries'][0]['seq'] = 2
    wire = rebuilt.to_dict()
    wire['expected']['entries'][0]['seq'] = 3
    assert item.expected['entries'][0]['seq'] == rebuilt.expected['entries'][0]['seq'] == 1
