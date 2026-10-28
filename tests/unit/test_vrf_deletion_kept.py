"""Deletion claims and kept configuration through baseline, artifact and replay."""
import pytest
from test_vrf_deleting import parent_reads
from test_vrf_kept import TABLE_READ, by_peer, kept_run, statuses, vrf_task


@pytest.mark.parametrize('vendor', ['ios', 'eos'])
@pytest.mark.parametrize('changed', [True, False])
def test_vrf_keeps_deletion_state(tmp_path, vendor, changed):
    name, before, after = parent_reads(vendor)
    before = {TABLE_READ[vendor]: before[TABLE_READ[vendor]]}
    after = {TABLE_READ[vendor]: after[TABLE_READ[vendor]]} if changed else before
    # The deletion target is unnamed. The unchanged control names the healthy
    # parent so its whole run can PASS without inventing another device record.
    result, _ = kept_run(tmp_path, vendor, before, after, vrf_task(vendor, 'UNRELATED' if changed else name))
    if not changed:
        assert result.status == 'PASS' and result.codes == []
    finding = by_peer(result, 'vrf')[name]
    assert finding['status'] == ('REFUTED' if changed else 'KEPT')
    assert finding['claim'] == ('configuration_kept' if changed else 'equal_at_baseline_and_read')
    assert finding['evidence']['fields']['being_deleted'] == {'baseline': False, 'read': changed}
    assert result.preservation['counts']['refuted'] == int(changed)
    assert 'VRFs outside intent must not start being deleted' in result.preservation['scope']


@pytest.mark.parametrize('vendor', ['ios', 'eos'])
def test_deleting_vrf_refutes_presence(tmp_path, vendor):
    name, before, after = parent_reads(vendor)
    result, plan = kept_run(tmp_path, vendor, {TABLE_READ[vendor]: before[TABLE_READ[vendor]]},
                            {TABLE_READ[vendor]: after[TABLE_READ[vendor]]}, vrf_task(vendor, name))
    assert statuses(result, plan, 'vrf.present') == ['failed']
    assert result.codes == ['STATE_MISMATCH', 'PRESERVATION_REFUTED']
    finding = next(item for item in result.findings if item.code == 'STATE_MISMATCH')
    assert finding.detail == (f'{name} present differs from the expressed value; '
                              'the subject must not be being deleted; observed present: true')
