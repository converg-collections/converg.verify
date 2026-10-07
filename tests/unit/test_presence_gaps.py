"""Presence-only categories retain named uncertainty through decide and enforce."""
import json
from copy import deepcopy
from dataclasses import replace

import pytest
from ansible.errors import AnsibleError
from ansible_collections.converg.verify.plugins.plugin_utils import (
    categories,
    deciding,
    preservation,
    spool,
)
from ansible_collections.converg.verify.plugins.plugin_utils import contract as c
from ansible_collections.converg.verify.plugins.plugin_utils.categories import bgp
from test_deciding import action, decided_run, enforce_action
from test_endpoint_preservation import counter_survivors
from test_gate_replay import rewrite_verdict
from test_preservation import integrated
from test_review_regressions import eos_raw, execute


@pytest.fixture(autouse=True)
def clean_spool():
    spool.close_run()
    spool.clear_capture_failure()
    yield
    spool.close_run()
    spool.clear_capture_failure()


def presence_category(monkeypatch, *, decode=bgp.decode):
    category = replace(bgp.CATEGORY, decode=decode,
        preservation=c.PreservationSpec(c.Health('present', c.Equals(True)), None, bgp.describe_preservation))
    monkeypatch.setitem(categories.REGISTRY, 'bgp', category)
    return category


def assert_gap_and_replay(tmp_path, monkeypatch, plan, fragments, reason, *, expected_status='PASS'):
    result = deciding.reconcile(plan, fragments)
    assert result.status == expected_status, result.summary
    assert result.preservation is not None, result.summary
    finding, = [entry for entry in result.preservation['findings'] if entry['exclusion_reason'] == reason]
    assert preservation.REASON_TEXT[reason] in result.summary
    assert finding['status'] == 'UNKNOWN' and not finding['in_scope']
    assert finding['detail']
    assert result.preservation['counts']['unknown'] >= 1
    run = decided_run(tmp_path, monkeypatch, plan, fragments)
    public = spool.read_document(run, 'verdict')
    assert public['preservation'] == result.preservation
    assert action(enforce_action, monkeypatch, args={'mode': 'audit'}).run()['converg_status'] == result.status
    if result.status == 'PASS':
        assert action(enforce_action, monkeypatch).run()['converg_status'] == 'PASS'
    else:
        with pytest.raises(AnsibleError, match=result.codes[0]):
            action(enforce_action, monkeypatch).run()
    # A published report cannot hide the gap during enforcement.
    forged = deepcopy(public)
    forged['preservation']['findings'].remove(finding)
    forged['preservation']['counts']['unknown'] -= 1
    rewrite_verdict(run, forged)
    with pytest.raises(AnsibleError, match='scope|evidence'):
        action(enforce_action, monkeypatch, args={'mode': 'audit'}).run()
    return finding


def test_presence_only_counter_reset_survives_actions(tmp_path, monkeypatch):
    original, plan, observed = counter_survivors(monkeypatch, [10, 9, 9])
    category = categories.get('ospf')
    monkeypatch.setitem(categories.REGISTRY, 'ospf', replace(category,
        preservation=replace(category.preservation, health=c.Health('present', c.Equals(True)))))
    sealed = {**plan.to_dict(), 'digest': plan.digest()}
    fragments = [{'device': plan.devices[0], 'plan_digest': plan.digest(),
                  'observations': [entry.to_dict() for entry in observed]}]
    finding = assert_gap_and_replay(tmp_path, monkeypatch, sealed, fragments, 'counter_reset_in_window',
                                   expected_status=original.status)
    assert finding['evidence']['counter']['values'] == [10, 9]


def test_presence_only_unreadable_health_survives_actions(tmp_path, monkeypatch):
    def decode(device, values, cell):
        family = bgp.decode(device, values, cell)
        return replace(family, records=tuple(replace(fact, unreadable=frozenset({'present'}))
            if fact.subject.key == '10.100.0.3' else fact for fact in family.records))

    presence_category(monkeypatch, decode=decode)
    _, plan, fragment = integrated()
    finding = assert_gap_and_replay(tmp_path, monkeypatch, plan, [fragment], 'health_field_unreadable')
    assert finding['evidence']['unreadable'] == ['present']


# These reasons do not all have a current per-survivor acquisition producer.
# Supply each at that boundary; keep evaluation, publication and replay real.
@pytest.mark.parametrize('reason', sorted(preservation.AVAILABILITY_REASONS - {
    'counter_reset_in_window', 'health_field_unreadable',
}))
def test_presence_only_named_availability_survives_actions(tmp_path, monkeypatch, reason):
    presence_category(monkeypatch)
    monkeypatch.setattr(preservation, '_read_problem', lambda *args: (reason, f'Named gap: {reason}.'))
    _, plan, fragment = integrated()
    assert_gap_and_replay(tmp_path, monkeypatch, plan, [fragment], reason)


def test_presence_only_bare_endpoint_gap_is_suppressed(tmp_path, monkeypatch):
    presence_category(monkeypatch)
    _, plan, fragment = integrated()
    run = decided_run(tmp_path, monkeypatch, plan, [fragment])
    public = spool.read_document(run, 'verdict')
    assert public['preservation']['findings'] == []
    assert public['preservation']['counts']['unknown'] == 0
    assert public['preservation']['scope'].count('makes no endpoint claim') == 1
    assert action(enforce_action, monkeypatch).run()['converg_status'] == 'PASS'


def test_presence_only_clock_gap_is_retained_without_an_injected_reason(tmp_path, monkeypatch):
    presence_category(monkeypatch)
    result, _ = execute(tmp_path, monkeypatch, json.dumps(eos_raw()))
    finding, = result['preservation']['findings']
    assert finding['status'] == 'UNKNOWN'
    assert finding['exclusion_reason'] == 'uncertified_clock_basis'
    assert action(enforce_action, monkeypatch).run()['converg_status'] == 'PASS'
    assert 'deleted_out_of_band' in {gap['reason'] for gap in result['preservation']['open']}


def test_presence_only_declared_witness_gap_is_retained(tmp_path, monkeypatch):
    category = replace(bgp.CATEGORY, preservation=replace(bgp.CATEGORY.preservation,
                       health=c.Health('present', c.Equals(True))))
    monkeypatch.setitem(categories.REGISTRY, 'bgp', category)
    _, plan, fragment = integrated(seconds=None)
    assert_gap_and_replay(tmp_path, monkeypatch, plan, [fragment], 'no_certified_age_witness')
