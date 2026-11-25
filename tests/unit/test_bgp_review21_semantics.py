"""Reproduce artifact-boundary issues observed in the incomplete review 21."""
from copy import deepcopy

import pytest
from ansible_collections.converg.verify.plugins.plugin_utils import (
    artifact,
    deciding,
    packs,
    planning,
)
from ansible_collections.converg.verify.plugins.plugin_utils.categories import bgp
from test_bgp_graceful_timer import CLEAR, IOS, callback, ios_commands, policy_plan  # noqa: F401
from test_bgp_replaced import observe
from test_bgp_review19_semantics import body


def passing_ios_body(capture_callback):
    policy = planning.SamplingPolicy(initial_delay=0, interval=5, deadline=16, required_samples=3)
    plan = policy_plan(capture_callback, [CLEAR], policy)
    sealed, fragments, _ = observe(plan, ios_commands('no_timer'))
    result = deciding.reconcile(sealed, fragments)
    document = body(sealed, fragments)
    assert result.status == 'PASS'
    assert artifact.recomputed_result(result, document)['status'] == 'PASS'
    assert {item['platform'] for item in document['intent']} == {IOS}
    assert any(item['read_id'] == bgp.NEIGHBOR_DETAIL_READ for item in document['reads'])
    assert all(item['platform'] == IOS for item in document['reads'])
    return result, deepcopy(document)


@pytest.mark.parametrize('change', ['pack', 'version'])
def test_artifact_rejects_observation_pack_conflicting_with_ios_reads(callback, change):  # noqa: F811
    result, document = passing_ios_body(callback)
    eos = packs.for_platform('arista.eos.eos')
    assert document['observations']
    for observation in document['observations']:
        if change == 'pack':
            observation.update(pack=eos.name, pack_version=eos.version)
        else:
            observation['pack_version'] = '9999.0.0'
    with pytest.raises(artifact.ArtifactError, match='pack identity differs from its declared platform'):
        artifact.recomputed_result(result, document)


@pytest.mark.parametrize('strip_fields', [False, True])
def test_artifact_rejects_readless_ios_claims_with_stripped_requirements(callback, strip_fields):  # noqa: F811
    result, document = passing_ios_body(callback)
    original_intents = deepcopy(document['intent'])
    document['reads'] = []
    document['observations'] = []
    assert document['obligations']
    for obligation in document['obligations']:
        obligation['reads'] = []
        if strip_fields:
            obligation['expected'].pop('graceful_timer', None)
            obligation['rows'] = [row for row in obligation['rows']
                                  if row['field'] not in {'graceful_timer', 'detail_state'}]
    assert document['intent'] == original_intents
    reason = 'proof fields' if strip_fields else 'subject read'
    with pytest.raises(artifact.ArtifactError, match='obligation omits a? ?platform-required ' + reason):
        artifact.recomputed_result(result, document)


def test_artifact_rejects_claims_without_any_platform_authority(callback):  # noqa: F811
    result, document = passing_ios_body(callback)
    document['intent'] = []
    document['reads'] = []
    document['observations'] = []
    for obligation in document['obligations']:
        obligation['reads'] = []
    with pytest.raises(artifact.ArtifactError, match='obligation has no platform declaration'):
        artifact.recomputed_result(result, document)
