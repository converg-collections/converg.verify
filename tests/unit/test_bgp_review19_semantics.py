"""A self-consistent digest must not remove a platform's required proof contract."""
import copy
import hashlib
import json

import pytest
from ansible_collections.converg.verify.plugins.plugin_utils import artifact, deciding
from ansible_collections.converg.verify.plugins.plugin_utils.categories import bgp
from test_bgp_graceful_timer import CLEAR, callback, ios_commands, ios_plan  # noqa: F401
from test_bgp_replaced import observe


def body(plan, fragments):
    return deciding.build_body_and_counts(plan, fragments)[0]


def stripped(capture_callback, keep_detail=False):
    plan = ios_plan(capture_callback, CLEAR)
    sealed, fragments, _ = observe(plan, ios_commands('direct_timer'))
    decision = deciding.reconcile(sealed, fragments)
    assert decision.status == 'FAIL'
    assert artifact.recomputed_result(decision, body(sealed, fragments))['status'] == 'FAIL'
    sealed, fragments = copy.deepcopy((sealed, fragments))
    details = {read['read'] for read in sealed['reads'] if read['read_id'] == bgp.NEIGHBOR_DETAIL_READ}
    assert details
    if not keep_detail:
        sealed['reads'] = [read for read in sealed['reads'] if read['read'] not in details]
    for obligation in sealed['obligations']:
        if not keep_detail:
            obligation['reads'] = [ref for ref in obligation['reads'] if ref not in details]
        obligation['rows'] = [row for row in obligation['rows'] if row['field'] not in {'graceful_timer', 'detail_state'}]
        obligation['expected'].pop('graceful_timer', None)
    sealed['digest'] = hashlib.sha256(json.dumps(
        {key: value for key, value in sealed.items() if key != 'digest'},
        sort_keys=True, separators=(',', ':')).encode()).hexdigest()
    for fragment in fragments:
        if not keep_detail:
            fragment['observations'] = [item for item in fragment['observations'] if item['read'] not in details]
        for item in fragment['observations']:
            item['error'] = None
        fragment['plan_digest'] = sealed['digest']
    return sealed, fragments


@pytest.mark.parametrize('keep_detail', [False, True], ids=['whole-contract', 'rows-and-expectation-only'])
def test_reconciliation_rejects_resealed_plan_without_required_detail(callback, keep_detail):  # noqa: F811
    sealed, fragments = stripped(callback, keep_detail)
    decision = deciding.reconcile(sealed, fragments)
    assert decision.status == 'FAIL', decision.summary
    assert 'INTEGRITY_FAILED' in decision.codes


@pytest.mark.parametrize('keep_detail', [False, True], ids=['whole-contract', 'rows-and-expectation-only'])
def test_artifact_validation_rejects_self_consistent_missing_detail_contract(callback, keep_detail):  # noqa: F811
    sealed, fragments = stripped(callback, keep_detail)
    decision = deciding.reconcile(sealed, fragments)
    with pytest.raises(artifact.ArtifactError):
        artifact.recomputed_result(decision, body(sealed, fragments))


def test_reconciliation_refuses_claims_that_drop_the_required_detail_read(callback):  # noqa: F811
    # Only the claims' reads change. The sealed obligations comparison leaves reads to the
    # platform proof contract, so the claims still match their intents and that contract refuses them.
    plan = ios_plan(callback, CLEAR)
    sealed, fragments, _ = observe(plan, ios_commands('direct_timer'))
    details = {read['read'] for read in sealed['reads'] if read['read_id'] == bgp.NEIGHBOR_DETAIL_READ}
    assert details
    for obligation in sealed['obligations']:
        obligation['reads'] = [ref for ref in obligation['reads'] if ref not in details]
    sealed['digest'] = hashlib.sha256(json.dumps(
        {key: value for key, value in sealed.items() if key != 'digest'},
        sort_keys=True, separators=(',', ':')).encode()).hexdigest()
    for fragment in fragments:
        fragment['plan_digest'] = sealed['digest']
    decision = deciding.reconcile(sealed, fragments)
    assert decision.status == 'FAIL', decision.summary
    problems = [detail for code, detail in decision.problems if code == 'INTEGRITY_FAILED']
    assert not [detail for detail in problems if 'differ from their intents' in detail], problems
    assert ('platform proof contract is invalid: obligation omits a platform-required subject read'
            in problems), problems
