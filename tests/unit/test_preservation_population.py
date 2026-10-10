"""A multi-kind family preserves only its declared population, including unknown membership."""
from copy import deepcopy
from dataclasses import replace

import pytest
from ansible.errors import AnsibleError
from ansible_collections.converg.verify.plugins.plugin_utils import (
    artifact,
    categories,
    deciding,
    observing,
    preservation,
    spool,
)
from ansible_collections.converg.verify.plugins.plugin_utils import contract as c
from ansible_collections.converg.verify.plugins.plugin_utils.categories import bgp
from test_deciding import action, decided_run, enforce_action
from test_gate_replay import rewrite_verdict
from test_preservation import integrated

pytestmark = pytest.mark.usefixtures("synthetic_negative_witness")


@pytest.fixture(autouse=True)
def clean_spool():
    spool.close_run()
    spool.clear_capture_failure()
    yield
    spool.close_run()
    spool.clear_capture_failure()


def install(monkeypatch, placement='readable', *, population=None):
    # Reuse the BGP transport and rows to exercise the real seal, decide and enforce path.
    # The test category's decoder yields adjacency, interface and process records.
    fields = (*bgp.FIELDS, c.FactField('kind', c.Role.CONFIG, optional=True,
                                     values={'adjacency', 'interface', 'process'}))

    def decode(device, values, cell, unreadable=None):
        family = bgp.decode(device, values, cell, unreadable)
        records = []
        for fact in family.records:
            values = {**fact.values, 'kind': 'adjacency'}
            unavailable = fact.unreadable
            if fact.subject.key == '10.100.0.3':
                if placement in {'absent', 'unreadable', 'wildcard'}:
                    values.pop('kind')
                if placement in {'unreadable', 'wildcard', 'retained_unreadable'}:
                    unavailable |= {'*' if placement == 'wildcard' else 'kind'}
            records.append(c.FactRecord(fact.subject, fields, values, unavailable))
        for key, kind in [('10.100.0.4', 'interface'), ('10.100.0.5', 'process')]:
            records.append(c.FactRecord(c.SubjectKey(device, cell, key), fields,
                                       {'key': key, 'present': True, 'local_as': 65001, 'kind': kind}))
        return replace(family, records=tuple(records))

    spec = replace(bgp.CATEGORY.preservation,
                   population=(c.FieldIn('kind', {'adjacency'}),) if population is None else population,
                   describe=lambda cell, count: (
                       ('adjacencies' if count is None else f'{count} adjacencies')
                       + ' present at read outside transcript intent'))
    category = replace(bgp.CATEGORY, fields=fields, decode=decode, preservation=spec)
    monkeypatch.setitem(categories.REGISTRY, 'bgp', category)
    return category


def publish(tmp_path, monkeypatch):
    decision, plan, fragment = integrated()
    run = decided_run(tmp_path, monkeypatch, plan, [fragment])
    record = spool.read_document(run, 'verdict')
    assert record['preservation'] == decision.preservation
    assert action(enforce_action, monkeypatch).run()['converg_status'] == 'PASS'
    replayed = deciding.reconcile(spool.read_document(run, 'plan'),
                                 [spool.read_document(run, observing.observation_document_name('ios-01'))], run_id=run.token)
    assert replayed.preservation == record['preservation']
    return run, record


def test_multikind_population_through_decide_and_enforce(tmp_path, monkeypatch):
    install(monkeypatch)
    _, record = publish(tmp_path, monkeypatch)
    report = record['preservation']
    assert [(f['peer'], f['status']) for f in report['findings']] == [('10.100.0.3', 'PRESERVED')]
    assert report['scope'] == 'adjacencies present at read outside transcript intent'
    assert '1 adjacencies present at read' in record['summary']
    assert report['findings'][0]['evidence']['fields']['kind'] == 'adjacency'


@pytest.mark.parametrize('placement', ['unreadable', 'absent', 'wildcard', 'retained_unreadable'])
def test_unknown_population_member_is_named(tmp_path, monkeypatch, placement):
    install(monkeypatch, placement)
    _, record = publish(tmp_path, monkeypatch)
    finding, = record['preservation']['findings']
    assert finding['peer'] == '10.100.0.3'
    assert finding['status'] == 'UNKNOWN'
    assert finding['exclusion_reason'] == 'population_undetermined'
    assert 'population membership cannot be determined' in finding['detail']
    assert record['preservation']['counts']['unknown'] == 1


def test_refuted_condition_excludes_despite_another_absent_field(tmp_path, monkeypatch):
    # Non-adjacencies lack state. Reversing condition order must not turn them into unknowns.
    install(monkeypatch, population=(c.FieldIn('state', {'Established'}), c.FieldIn('kind', {'adjacency'})))
    _, record = publish(tmp_path, monkeypatch)
    assert [f['peer'] for f in record['preservation']['findings']] == ['10.100.0.3']


def test_empty_population_keeps_every_unnamed_record(tmp_path, monkeypatch):
    install(monkeypatch, population=())
    _, record = publish(tmp_path, monkeypatch)
    assert [(f['peer'], f['status']) for f in record['preservation']['findings']] == [
        ('10.100.0.3', 'PRESERVED'), ('10.100.0.4', 'UNKNOWN'), ('10.100.0.5', 'UNKNOWN')]


@pytest.mark.parametrize('edit', ['excluded', 'absent', 'unreadable'])
def test_population_replay_rejects_edited_membership(tmp_path, monkeypatch, edit):
    install(monkeypatch)
    run, record = publish(tmp_path, monkeypatch)
    evidence = record['preservation']['findings'][0]['evidence']
    if edit == 'excluded':
        evidence['fields']['kind'] = 'interface'
    elif edit == 'absent':
        del evidence['fields']['kind']
    else:
        evidence['unreadable'] = ['kind']
    # Exercise declaration validation independently of full observation recomputation.
    with pytest.raises(ValueError, match='preservation population'):
        preservation.validate_result(record['preservation'], 'PASS', [])
    rewrite_verdict(run, record)
    with pytest.raises(AnsibleError, match='INTEGRITY_FAILED.*preservation population'):
        action(enforce_action, monkeypatch).run()


def test_replay_uses_the_code_population(tmp_path, monkeypatch):
    category = install(monkeypatch)
    run, record = publish(tmp_path, monkeypatch)
    plan = spool.read_document(run, 'plan')
    assert set(plan['preservation']) <= {'enabled', 'started_monotonic', 'excluded', 'subjects'}
    changed = replace(category, preservation=replace(category.preservation, population=(c.FieldIn('kind', {'process'}),)))
    monkeypatch.setitem(categories.REGISTRY, 'bgp', changed)
    with pytest.raises(AnsibleError, match='INTEGRITY_FAILED.*preservation population'):
        action(enforce_action, monkeypatch).run()
    assert record['preservation']['findings'][0]['evidence']['fields']['kind'] == 'adjacency'


def test_unknown_membership_cannot_be_relabelled(tmp_path, monkeypatch):
    install(monkeypatch, 'unreadable')
    _, record = publish(tmp_path, monkeypatch)
    forged = deepcopy(record['preservation'])
    forged['findings'][0]['exclusion_reason'] = 'no_certified_age_witness'
    with pytest.raises(ValueError, match='unreadable preservation population'):
        preservation.validate_result(forged, 'PASS', [])


def test_population_is_immutable():
    conditions = [c.FieldIn('kind', {'adjacency'})]
    spec = replace(bgp.CATEGORY.preservation, population=conditions)
    conditions.clear()
    assert spec.population == (c.FieldIn('kind', {'adjacency'}),)


def test_population_fields_are_validated_at_publication(tmp_path, monkeypatch):
    install(monkeypatch)
    decision, plan, fragment = integrated()
    decision.preservation['findings'][0]['evidence']['fields']['kind'] = 'interface'
    body, _ = deciding.build_body_and_counts(plan, [fragment])
    with pytest.raises(artifact.ArtifactError, match='preservation population'):
        artifact.write(tmp_path, 'population', decision, body, {})


def test_unknown_member_does_not_hide_readable_survivors(tmp_path, monkeypatch):
    install(monkeypatch, 'unreadable')
    _, plan, fragment = integrated()
    for acquisition in fragment['observations'][0]['rounds']:
        peers = acquisition['value']['neighbors']
        peers['10.100.0.6'] = deepcopy(peers['10.100.0.3'])
    run = decided_run(tmp_path, monkeypatch, plan, [fragment])
    record = spool.read_document(run, 'verdict')
    assert [(f['peer'], f['status']) for f in record['preservation']['findings']] == [
        ('10.100.0.3', 'UNKNOWN'), ('10.100.0.6', 'PRESERVED')]
    assert action(enforce_action, monkeypatch).run()['converg_status'] == 'PASS'
