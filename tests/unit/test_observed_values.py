"""Observed scalar failures survive publication, enforcement and replay safely."""
import json
from copy import deepcopy
from dataclasses import replace

import pytest
from ansible.errors import AnsibleError
from ansible_collections.converg.verify.plugins.plugin_utils import (
    artifact,
    categories,
    deciding,
    evidence_text,
    obligations,
    spool,
)
from ansible_collections.converg.verify.plugins.plugin_utils import contract as c
from ansible_collections.converg.verify.plugins.plugin_utils.records import Obligation
from test_deciding import action, decided_run, enforce_action, fragment, seal, shared_plan
from test_structured_expected import clean_spool, structured_case  # noqa: F401


def published(tmp_path, monkeypatch, plan, fragments):
    result = deciding.reconcile(plan, fragments)
    body, _ = deciding.build_body_and_counts(plan, fragments)
    written = artifact.write(tmp_path / 'evidence', 'observed-values', result, body, {})
    assert artifact.recomputed_result(result, body)['summary'] == result.summary
    assert json.loads(written.path.read_text())['result']['summary'] == result.summary
    run = decided_run(tmp_path, monkeypatch, plan, fragments)
    public = spool.read_document(run, 'verdict')
    assert public['summary'] == result.summary
    audit = action(enforce_action, monkeypatch, args={'mode': 'audit'}).run()
    assert audit['converg_status'] == result.status
    sealed, retained, problems = deciding.load_evidence(run)
    assert not problems
    replay = deciding.reconcile(sealed, retained, run_id=run.token)
    assert replay.summary == public['summary']
    assert replay.codes == result.codes
    if result.status == 'FAIL':
        with pytest.raises(AnsibleError) as error:
            action(enforce_action, monkeypatch).run()
        assert result.summary in str(error.value)
    else:
        assert action(enforce_action, monkeypatch).run()['converg_status'] == 'PASS'
    return result


def mode_case(monkeypatch, value, *, missing=False, unreadable=False):
    plan, fragments = structured_case(monkeypatch, entries=[])
    field = c.FactField('mode', c.Role.CONFIG, lambda value: True, optional=True)

    def rows(item):
        return (c.Row(item.subject, 'mode', c.Equals('passive'), c.Polarity.ASSERTED,
                      'point', 'point', 'show mode', detail='member has a different mode'),)

    def decode(device, values, cell, *, unreadable):
        return c.FamilyFacts((c.FactRecord(c.SubjectKey(device, cell, 'member'), (field,),
                                         values['acl.list'], unreadable_fields),))

    unreadable_fields = frozenset({'mode'}) if unreadable else frozenset()
    category = replace(categories.get('acl'), fields=(field,), rows=rows, decode=decode,
                       kinds=(c.ClaimKind('acl.mode', ('acl.list',), False),),
                       preservation=c.PreservationSpec(c.Health('mode', c.Equals('passive')), None,
                                                       lambda cell, count=None: 'members'))
    monkeypatch.setitem(categories.REGISTRY, 'acl', category)
    item = Obligation('0000000000000003', 'ios-01', 'acl.mode', 'member', {'mode': 'passive'},
                      cell={'afi': 'ipv4'}, category='acl', reads=('ff310fed8a928b0a',))
    item = replace(item, rows=rows(item))
    # No intent derives the mode claim. This stand-in plays that intent at seal and at both
    # decision boundaries; it is built from literal values, never from the plan under test.
    monkeypatch.setattr(obligations, 'derive', lambda intents: [replace(item, reads=())])
    plan['obligations'] = [item.to_dict()]
    seal(plan)
    fragments[0]['plan_digest'] = plan['digest']
    fragments[0]['observations'][0]['rounds'][0]['value'] = {} if missing else {'mode': value}
    return plan, fragments


@pytest.mark.parametrize('state,remote,expected', [
    ('Idle', 65002, 'observed state: "Idle"'),
    ('Established', 65999, 'observed remote_as: 65999'),
    ('Idle', 65999, 'observed remote_as: 65999'),
])
def test_bgp_default_vrf_failure_names_observation(tmp_path, monkeypatch, state, remote, expected):
    plan = shared_plan()
    frag = fragment(state=state)
    # Both reads describe the same peer; this control targets an observed mismatch
    # with intent, not an unjoinable summary/detail pair.
    for observation in frag['observations']:
        for acquisition in observation['rounds']:
            acquisition['value']['neighbors']['10.100.0.2']['remote_as'] = remote
    result = published(tmp_path, monkeypatch, plan, [frag])
    assert expected in result.summary
    if state == 'Idle' and remote == 65002:
        assert any('observed state: "Idle"' in finding.detail for finding in result.findings)
    assert result.codes == (['STATE_MISMATCH', 'CONVERGENCE_TIMEOUT'] if remote != 65002 else ['CONVERGENCE_TIMEOUT'])


@pytest.mark.parametrize('value,expected', [
    ('active', '"active"'), (True, 'true'), (5, '5'), (1.5, '1.5'), (None, 'null'),
    (['active', 2, False, None], '["active", 2, false, null]'),
    ('a' * 40, 'not shown'), ('0822455D0A16', 'not shown'),
    ('password 7 0822455D0A16', 'not shown'), (['active', 'a' * 40], 'not shown'),
    ({'mode': 'active'}, 'not shown'), ([['active']], 'not shown'),
    ('x ' * 39 + 'xy', 'not shown'), ('x ' * 38 + 'xy', '"' + 'x ' * 38 + 'xy"'),
], ids=['mode', 'bool', 'int', 'float', 'null', 'list', 'token', 'type7', 'password',
        'list-secret', 'mapping', 'nested', 'over-limit', 'at-limit'])
def test_mode_failure_publication(tmp_path, monkeypatch, value, expected):
    plan, fragments = mode_case(monkeypatch, value)
    sealed_rows = deepcopy(plan['obligations'][0]['rows'])
    result = published(tmp_path, monkeypatch, plan, fragments)
    assert result.codes == ['STATE_MISMATCH']
    assert f'member has a different mode; observed mode: {expected}' in result.summary
    assert plan['obligations'][0]['rows'] == sealed_rows
    if expected == 'not shown' and isinstance(value, str):
        assert value not in result.summary
        assert all(value not in finding.detail for finding in result.findings)


@pytest.mark.parametrize('missing,unreadable', [(True, False), (False, True)])
def test_missing_or_unreadable_mode_keeps_existing_failure(tmp_path, monkeypatch, missing, unreadable):
    plan, fragments = mode_case(monkeypatch, 'active', missing=missing, unreadable=unreadable)
    result = published(tmp_path, monkeypatch, plan, fragments)
    assert result.codes == ['EVIDENCE_UNAVAILABLE']
    assert ('field_missing' if missing else 'field_unreadable') in result.summary
    assert 'observed mode:' not in result.summary


@pytest.mark.parametrize('value', [float('inf'), float('nan'), pytest.param(10 ** 5000, id='huge-int'), object(), [0] * 17, ('a' * 40,), '\nactive', '{active}'])
def test_non_json_and_unbounded_values_are_withheld(value):
    assert evidence_text.observed_value(value) == 'not shown'
