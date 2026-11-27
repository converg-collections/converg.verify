"""A self-consistent read/pack rewrite must not contradict retained IOS intents."""
from copy import deepcopy

import pytest
from ansible_collections.converg.verify.plugins.plugin_utils import (
    artifact,
    bindings,
    deciding,
    packs,
    planning,
)
from ansible_collections.converg.verify.plugins.plugin_utils.categories import bgp
from ansible_collections.converg.verify.plugins.plugin_utils.records import ReadInstance
from test_bgp_graceful_timer import CLEAR, IOS, callback, ios_commands, policy_plan  # noqa: F401
from test_bgp_replaced import observe
from test_bgp_review19_semantics import body
from test_deciding import seal


def conflicting_platforms(capture_callback):
    policy = planning.SamplingPolicy(initial_delay=0, interval=5, deadline=16, required_samples=3)
    plan = policy_plan(capture_callback, [CLEAR], policy)
    sealed, fragments, observations = observe(plan, ios_commands('direct_timer'))
    assert all(len(item.rounds) == 4 for item in observations)
    original = deciding.reconcile(sealed, fragments)
    assert original.status == 'FAIL'
    assert artifact.recomputed_result(original, body(sealed, fragments))['status'] == 'FAIL'
    sealed, fragments = deepcopy((sealed, fragments))
    intents = deepcopy(sealed['intents'])
    assert {item['platform'] for item in intents} == {IOS}
    eos = 'arista.eos.eos'
    detail, = [read['read'] for read in sealed['reads'] if read['read_id'] == bgp.NEIGHBOR_DETAIL_READ]
    translation = {}
    reads = []
    for read in sealed['reads']:
        if read['read'] == detail:
            continue
        declaration = bindings.read_for(eos, read['read_id'], bgp.CELL)
        rewritten = ReadInstance.create(read['device'], eos, read['read_id'], bgp.CELL, read['parameters'],
                                        declaration.command_for(read['parameters'], bgp.CELL))
        translation[read['read']] = rewritten.read
        reads.append(rewritten.to_dict())
    sealed['reads'] = reads
    for claim in sealed['obligations']:
        claim['reads'] = [translation[ref] for ref in claim['reads'] if ref != detail]
        claim['rows'] = [row for row in claim['rows'] if row['field'] not in {'graceful_timer', 'detail_state'}]
        claim['expected'].pop('graceful_timer', None)
    pack = packs.for_platform(eos)
    for fragment in fragments:
        fragment['observations'] = [item for item in fragment['observations'] if item['read'] != detail]
        for observation in fragment['observations']:
            observation.update(read=translation[observation['read']], pack=pack.name, pack_version=pack.version, error=None)
            for acquisition in observation['rounds']:
                for neighbor in acquisition['value'].get('neighbors', {}).values():
                    neighbor.pop('age', None)
        sealed['packs'][fragment['device']] = eos
    seal(sealed)
    for fragment in fragments:
        fragment['plan_digest'] = sealed['digest']
    assert sealed['intents'] == intents
    # Isolate contradictory platform authority, not malformed read identities.
    assert all(ReadInstance.from_dict(read).platform == eos for read in sealed['reads'])
    return sealed, fragments


def test_reconciliation_rejects_eos_reads_with_retained_ios_intents(callback):  # noqa: F811
    sealed, fragments = conflicting_platforms(callback)
    result = deciding.reconcile(sealed, fragments)
    assert result.status == 'FAIL', result.summary
    assert 'INTEGRITY_FAILED' in result.codes
    # The platform check runs before the obligations are compared, and its own text is the reason.
    detail = 'no valid sealed policy or reads: conflicting platform declarations for one device'
    assert ('INTEGRITY_FAILED', detail) in result.problems, result.problems


def test_artifact_rejects_eos_reads_with_retained_ios_intents(callback):  # noqa: F811
    sealed, fragments = conflicting_platforms(callback)
    result = deciding.reconcile(sealed, fragments)
    with pytest.raises(artifact.ArtifactError, match='conflicting platform declarations for one device'):
        artifact.recomputed_result(result, body(sealed, fragments))
