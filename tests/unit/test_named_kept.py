"""A named subject keeps every kept field its obligations do not set, from the baseline to the read.

Each case is a pair of real access-list reads of one device in capture order, run through the
baseline collector, the seal, `reconcile`, the written artifact and its replay (`kept_run`).
"""
from copy import deepcopy

import pytest
from ansible_collections.converg.verify.plugins.plugin_utils import adapters, preservation
from test_acl_category import EOS, deny, permit, task
from test_acl_kept import by_peer, eos_reads, kept_run

NAMED = 'CONVERG_ACL_V4'


def listed(name=NAMED, state='merged'):
    """An eos_acls task that names the list and sets no entries."""
    action = 'arista.eos.eos_acls'
    args = {'state': state, 'config': [{'afi': 'ipv4', 'acls': [{'name': name}]}]}
    return {'sequence': 1, 'host': 'eos-01', 'action': action, 'args_available': True,
            'arg_keys': sorted(args), 'fields': adapters.for_action(action).extract(args)}


def test_named_subject_without_a_kept_claim_is_compared(tmp_path):
    # P-E3 appended entry 60 to CONVERG_ACL_V4; the play names the list and sets no entries.
    result, _ = kept_run(tmp_path, EOS, eos_reads('pe1'), eos_reads('pe3'), listed())
    finding = by_peer(result)[NAMED]
    assert finding['status'] == 'REFUTED' and finding['claim'] == 'configuration_kept'
    assert finding['in_scope'] is True and finding['evidence_scope'] == 'endpoints'
    assert finding['detail'].startswith('entries changed from ')
    assert finding['detail'].endswith(f'The play names {NAMED} and does not set entries.')
    pair = finding['evidence']['fields']['entries']
    assert [entry['seq'] for entry in pair['baseline']] == [10, 20, 30, 40, 50]
    assert [entry['seq'] for entry in pair['read']] == [10, 20, 30, 40, 50, 60]
    assert result.status == 'FAIL' and result.codes == ['PRESERVATION_REFUTED']
    assert all(item.status == 'met' for item in result.findings)
    counts = result.preservation['counts']
    assert counts['refuted'] == 1 and counts[preservation.NAMED_COUNT] == 1


def test_named_subject_unchanged_is_kept_and_counted(tmp_path):
    result, _ = kept_run(tmp_path, EOS, eos_reads('pe1'), eos_reads('pe1'), listed())
    finding = by_peer(result)[NAMED]
    assert finding['status'] == 'KEPT' and finding['claim'] == 'equal_at_baseline_and_read'
    assert result.status == 'PASS', result.summary
    assert result.preservation['counts'][preservation.NAMED_COUNT] == 1
    assert '1 named subject compared on configuration the play does not set' in result.summary


def test_an_obligation_that_sets_a_kept_field_decides(tmp_path):
    # The same change, with the play setting the entries: the entry obligation decides.
    added = task(EOS, [{'grant': 'permit', 'protocol': 'tcp', 'source': {'any': True},
                        'destination': {'any': True, 'port_protocol': {'eq': '443'}}}])
    result, _ = kept_run(tmp_path, EOS, eos_reads('pe1'), eos_reads('pe3'), added)
    assert NAMED not in by_peer(result)
    assert result.preservation['counts'][preservation.NAMED_COUNT] == 0


def test_a_subject_named_only_by_an_unclaimed_task_is_not_compared(tmp_path):
    # eos_acls deleted derives no obligation, so nothing says what the play meant for the list.
    other = task(EOS, [permit(20), deny(30)], name='CONVERG_ACL_ORD')
    result, _ = kept_run(tmp_path, EOS, eos_reads('pe1'), eos_reads('pe3'), other, listed(state='deleted'))
    assert NAMED not in by_peer(result)
    assert NAMED in result.preservation['context']['excluded']['eos-01']
    assert result.preservation['counts'][preservation.NAMED_COUNT] == 0


@pytest.mark.parametrize('change', [1, -1])
def test_the_named_count_is_checked(tmp_path, change):
    result, _ = kept_run(tmp_path, EOS, eos_reads('pe1'), eos_reads('pe1'), listed())
    report = deepcopy(result.preservation)
    report['counts'][preservation.NAMED_COUNT] += change
    with pytest.raises(ValueError, match='counts do not match'):
        preservation.validate_result(report, result.status, result.codes)


def test_without_a_baseline_nothing_is_compared(tmp_path):
    result, _ = kept_run(tmp_path, EOS, eos_reads('pe1'), eos_reads('pe3'), listed(), with_baseline=False)
    assert result.status == 'PASS' and result.preservation['findings'] == []
    assert preservation.NAMED_COUNT not in result.preservation['counts']
