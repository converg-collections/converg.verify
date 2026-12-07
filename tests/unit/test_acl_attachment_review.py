"""Review regressions for local attachment gaps and operator diagnostics."""
import pytest
from ansible_collections.converg.verify.plugins.plugin_utils import (
    artifact,
    classify,
    deciding,
    planning,
)
from ansible_collections.converg.verify.plugins.plugin_utils.bindings import (
    acl_attachment_fields as f,
)
from ansible_collections.converg.verify.plugins.plugin_utils.bindings import (
    eos_acl,
    ios_acl_attachment,
)
from ansible_collections.converg.verify.plugins.plugin_utils.categories import (
    acl_attachment as category,
)
from ansible_collections.converg.verify.plugins.plugin_utils.packs import interface_blocks as ib
from ansible_collections.converg.verify.plugins.plugin_utils.packs.base import PackError
from test_acl_attachment import (
    EOS,
    IOS,
    a3_task,
    clean_spool,
    eos_captures,
    interface,
    ios_captures,
    observe,
    plan_for,
    publish,
    task,
    unclaimed_plan,
)
from test_seal_logic import HOSTVARS

__all__ = ['clean_spool']


def test_disagreement_reason_publishes_and_replays(tmp_path, monkeypatch):
    captures = ios_captures()
    captures[f.SLOTS_READ] = captures[f.SLOTS_READ].replace(' ip access-group CV_IN in\n', '')
    captured = a3_task()
    sealed, fragments, _ = observe(plan_for(captured), captures)
    result, body = publish(tmp_path, monkeypatch, sealed, fragments, 'FAIL', captured)
    assert result.codes == ['EVIDENCE_UNAVAILABLE']
    assert 'unreadable (slot_disagreement)' in result.summary
    assert 'unreadable (slot_disagreement)' in artifact.recomputed_result(result, body)['summary']
    assert any(item.status == 'met' for item in result.findings)


@pytest.mark.parametrize('read', [f.SLOTS_READ, ib.PLATFORM_INTERFACES])
def test_interface_existence_disagreement_is_symmetric(tmp_path, monkeypatch, read):
    captures = ios_captures()
    captures[read] = captures[read].replace(
        'interface GigabitEthernet3\n ip access-group CV_IN in\n ipv6 traffic-filter CV6_IN in\n', '')
    captured = a3_task()
    sealed, fragments, _ = observe(plan_for(captured), captures)
    result, body = publish(tmp_path, monkeypatch, sealed, fragments, 'FAIL', captured)
    assert result.codes == ['EVIDENCE_UNAVAILABLE']
    assert 'unreadable (slot_disagreement)' in result.summary
    assert artifact.recomputed_result(result, body)['summary'] == result.summary
    assert any(item.status == 'met' for item in result.findings)


@pytest.mark.parametrize('line,reason', [
    ('ip access-group CONVERG_ACL_SAME bogus out', 'unmodelled_kind'),
    ('ip access-group DIFFERENT out', 'slot_disagreement'),
])
def test_eos_bad_slot_is_local(tmp_path, monkeypatch, line, reason):
    captures = eos_captures()
    captures[ib.PLATFORM_INTERFACES] = captures[ib.PLATFORM_INTERFACES].replace(
        'ip access-group CONVERG_ACL_SAME out', line)
    # The damaged out slot must not prevent another family or another interface from passing.
    good = task(EOS, [interface('Ethernet1', ipv6_in='CONVERG_ACL_V6', ipv4_out='CONVERG_ACL_SAME'),
                      interface('Ethernet2')], 'replaced')
    plan = plan_for(good)
    sealed, fragments, _ = observe(plan, captures)
    result, body = publish(tmp_path, monkeypatch, sealed, fragments, 'FAIL', good)
    assert 'INTEGRITY_FAILED' not in result.codes
    assert 'unreadable (' + reason + ')' in result.summary
    e2 = {item.obligation_id for item in plan.obligations if item.peer == 'Ethernet2'}
    assert all(item.status == 'met' for item in result.findings if item.obligation_id in e2)
    assert artifact.recomputed_result(result, body)['summary'] == result.summary
    sealed, fragments, _ = observe(plan_for(task(EOS, [interface('Ethernet1', ipv6_in='CONVERG_ACL_V6')])), captures)
    assert deciding.reconcile(sealed, fragments).status == 'PASS'


def test_undefined_list_caveat_on_pass_and_correct_missing_read(tmp_path, monkeypatch):
    captured = task(IOS, [interface('Gi4', ipv4_in='CV_NODEF')])
    plan = plan_for(captured)
    sealed, fragments, _ = observe(plan, ios_captures())
    result, body = publish(tmp_path, monkeypatch, sealed, fragments, 'PASS', captured)
    caveat = 'list existence is not checked; on IOS an undefined list passes all traffic'
    assert caveat in result.summary
    assert caveat in artifact.recomputed_result(result, body)['summary']
    assert category.CATEGORY.kind(category.BOUND).missing is None
    missing = deciding.reconcile(sealed, [])
    assert missing.status == 'FAIL'
    assert caveat + ' was not observed' not in missing.summary
    assert any('acl_attachment.bound was not observed' in finding.detail for finding in missing.findings)


def test_slots_parse_errors_name_the_slots_read():
    raw = 'unplaced-secret\n'
    with pytest.raises(PackError) as caught:
        ios_acl_attachment.parse_slots(raw)
    assert f.SLOTS_READ in str(caught.value)
    assert ib.PLATFORM_INTERFACES not in str(caught.value)
    assert raw.strip() not in str(caught.value)
    with pytest.raises(PackError, match=ib.PLATFORM_INTERFACES):
        ib.parse_ios_blocks(raw)


def test_include_noise_and_unplaced_leading_line(tmp_path, monkeypatch):
    captures = ios_captures()
    captures[f.SLOTS_READ] = (' ip access-group LEADING_SECRET in\n' + captures[f.SLOTS_READ]).replace(
        'interface GigabitEthernet3\n',
        'interface GigabitEthernet3\n description ip access-group DESCRIPTION_SECRET in\n'
        ' remark ipv6 traffic-filter REMARK_SECRET in\n')
    parsed = ios_acl_attachment.parse_slots(captures[f.SLOTS_READ])
    assert len(parsed.unreadable) == 1
    part = parsed.unreadable[0]
    assert part.key == '' and part.fields is None and part.reason == 'unmodelled_kind'
    assert 'line 1, block 0' in part.text
    captured = a3_task()
    sealed, fragments, _ = observe(plan_for(captured), captures)
    result, body = publish(tmp_path, monkeypatch, sealed, fragments, 'PASS', captured)
    assert all(token not in str(body) for token in ('LEADING_SECRET', 'DESCRIPTION_SECRET', 'REMARK_SECRET'))
    assert artifact.recomputed_result(result, body)['summary'] == result.summary


def test_trailing_template_slot_is_not_proven():
    captures = ios_captures()
    captures[ib.PLATFORM_INTERFACES] += ' no ip address\n'
    captures[f.SLOTS_READ] += ' ip access-group TEMPLATE_ACL in\n'
    sealed, fragments, _ = observe(plan_for(task(IOS, [interface('Gi5', ipv4_in='TEMPLATE_ACL')])), captures)
    result = deciding.reconcile(sealed, fragments)
    assert result.codes == ['EVIDENCE_UNAVAILABLE']
    assert 'unreadable (slot_disagreement)' in result.summary


@pytest.mark.parametrize('config', [
    [{'name': 'not-an-interface'}],
    [interface('Ethernet1', ipv4_in='A'), interface('ethernet1', ipv4_in='B')],
    [{'name': 'Ethernet1', 'access_groups': [{'afi': 'mac'}]}],
])
def test_invalid_eos_arguments_precede_certification(config):
    assert eos_acl.ATTACHMENT_CERTIFIED is True
    captured = task(EOS, config)
    classification = classify.classify(planning.captured_task(captured), planning.network_hosts(HOSTVARS))
    assert 'field(s)' in classification.reason and 'config[' in classification.reason
    plan = unclaimed_plan(captured)
    assert not any(item.category == 'acl_attachment' for item in plan.obligations)
    assert {item['reason'] for item in plan.coverage if item['sequence'] == 1} == {'no_admission_for_leaf'}
