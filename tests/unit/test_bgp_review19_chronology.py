"""Synthetic expiry ordering uses measured before/after bodies, never a new lab claim."""
import pytest
from ansible_collections.converg.verify.plugins.plugin_utils import deciding
from ansible_collections.converg.verify.plugins.plugin_utils.categories import bgp
from test_bgp_graceful_timer import (
    CLEAR,
    ONE_ROUND,
    PEER,
    REMOTE_ONLY,
    SAMPLED,
    callback,  # noqa: F401
    expiry_commands,
    finding,
    policy_plan,
)
from test_bgp_replaced import observe


@pytest.mark.parametrize('entry', [CLEAR, REMOTE_ONLY], ids=['clear', 'remote-as'])
@pytest.mark.parametrize('policy', [ONE_ROUND, SAMPLED], ids=['one-round', 'sampled'])
def test_expiry_follows_actual_read_order_and_never_reverts(callback, entry, policy):  # noqa: F811
    plan = policy_plan(callback, [entry], policy)
    sealed, fragments, observations = observe(plan, expiry_commands(plan))
    reads = {read.read_id: read for read in plan.reads}
    summary_read, detail_read = reads['bgp.summary'], reads[bgp.NEIGHBOR_DETAIL_READ]
    by_read = {item.read: item for item in observations}
    summary, detail = by_read[summary_read.read], by_read[detail_read.read]
    first_summary = summary.rounds[0].value['neighbors'][PEER]
    first_detail = detail.rounds[0].value['neighbors'][PEER]
    if plan.reads.index(summary_read) < plan.reads.index(detail_read):
        assert first_summary['state'] == 'Established'
        assert first_detail['state'] == 'Idle (Admin)'
    else:
        assert first_detail['graceful_timer'] == 'running'
        assert first_summary['state'] == 'Idle (Admin)'
    # Once expired, later rounds cannot jump back to the pre-expiry capture.
    for sample in (*summary.rounds[1:], *detail.rounds[1:]):
        assert sample.value['neighbors'][PEER]['state'] == 'Idle (Admin)'
    decision = deciding.reconcile(sealed, fragments)
    assert decision.status == 'FAIL', decision.summary
    assert finding(decision, plan, bgp.SESSION_ESTABLISHED).status == 'failed'
    if 'shutdown' in entry:
        assert finding(decision, plan, bgp.NEIGHBOR_NO_SHUTDOWN_LINE).status == 'failed'
