"""Expiry retains point evidence but never licenses an unsettled temporal claim."""
from dataclasses import replace

import pytest
from ansible_collections.converg.verify.plugins.plugin_utils import deciding
from ansible_collections.converg.verify.plugins.plugin_utils.records import (
    DEADLINE_EXPIRED,
    HORIZON_EXPIRED,
    _plain,
)
from ospf_set_gate import IOS, raw, reconcile
from test_fact_index import inputs, value


@pytest.mark.parametrize('error,code', [(DEADLINE_EXPIRED, 'CONVERGENCE_TIMEOUT'),
                                        (HORIZON_EXPIRED, 'OBSERVATION_FAILED')])
def test_expired_healthy_history_never_licenses_temporal_claim(error, code):
    plan, fragment, _, _ = inputs(values=[value(seconds=100)] * 3)
    fragment['observations'][0]['error'] = error
    result = deciding.reconcile(plan, [fragment])
    assert result.status == 'FAIL' and result.codes == [code]
    assert [finding.status for finding in result.findings] == ['met', 'met', 'failed']
    assert result.findings[-1].evidence_scope == 'none'
    assert 'did not settle before the observation ended' in result.findings[-1].detail


def test_expired_missing_neighbor_keeps_refutation():
    plan, fragment, _, _ = inputs(values=[{'local_as': 65001, 'neighbors': {}}])
    fragment['observations'][0]['error'] = DEADLINE_EXPIRED
    result = deciding.reconcile(plan, [fragment])
    assert result.codes == ['STATE_MISMATCH', 'CONVERGENCE_TIMEOUT']
    assert result.findings[0].status == 'met'
    assert all(f.code == 'STATE_MISMATCH' for f in result.findings[1:])


def test_counter_increase_keeps_mismatch_with_timeout_row(monkeypatch):
    names = [f'ios_ospf_neighbor_detail_chain_{n}.txt' for n in (0, 2)]

    def increased(observed):
        # Synthetic counter change on the healthy FULL member of the real set.
        observation = observed[1]
        rounds = list(observation.rounds)
        val = _plain(rounds[-1].value)
        val['10.100.255.2/GigabitEthernet5']['state_changes'] += 1
        rounds[-1] = replace(rounds[-1], value=val)
        observed[1] = replace(observation, rounds=tuple(rounds))
        return observed

    result, _, _ = reconcile(monkeypatch, IOS, ['GigabitEthernet5'],
        raw('ios_ospf_interface_loopback_drother.txt'), [raw(n) for n in names],
        captured_names=names, edit_observations=increased)
    assert result.status == 'FAIL' and 'STATE_MISMATCH' in result.codes
    assert 'counter increased by 1' in result.summary
