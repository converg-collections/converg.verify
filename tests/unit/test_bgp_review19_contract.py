"""Independent controls for the binding declaration and each mandatory-proof clause."""
from dataclasses import replace

import pytest
from ansible_collections.converg.verify.plugins.plugin_utils import bindings
from ansible_collections.converg.verify.plugins.plugin_utils.bindings import ios_bgp
from ansible_collections.converg.verify.plugins.plugin_utils.categories import bgp
from ansible_collections.converg.verify.plugins.plugin_utils.records import ReadInstance
from test_bgp_graceful_timer import CLEAR, IOS, callback, ios_plan  # noqa: F401


def test_ios_timer_kinds_declare_their_required_proof_fields():
    assert dict(ios_bgp.BINDING.kind_fields) == {
        bgp.SESSION_ESTABLISHED: ('graceful_timer', 'detail_state'),
        bgp.NEIGHBOR_NO_SHUTDOWN_LINE: ('graceful_timer', 'detail_state'),
    }
    assert not bindings.get('bgp', 'arista.eos.eos').kind_fields


@pytest.mark.parametrize('field', ['graceful_timer', 'detail_state'])
def test_required_field_cannot_disappear_with_all_reads_present(callback, field):  # noqa: F811
    plan = ios_plan(callback, CLEAR)
    claim = next(item for item in plan.obligations if item.kind == bgp.SESSION_ESTABLISHED)
    bindings.validate_kind_requirements(claim, IOS, plan.reads)
    changed = replace(claim, rows=tuple(row for row in claim.rows if row.field != field))
    with pytest.raises(ValueError, match='platform-required proof fields'):
        bindings.validate_kind_requirements(changed, IOS, plan.reads)


def test_required_read_cannot_disappear_with_all_fields_present(callback):  # noqa: F811
    plan = ios_plan(callback, CLEAR)
    claim = next(item for item in plan.obligations if item.kind == bgp.SESSION_ESTABLISHED)
    detail = next(read for read in plan.reads if read.read_id == bgp.NEIGHBOR_DETAIL_READ)
    changed = replace(claim, reads=tuple(ref for ref in claim.reads if ref != detail.read))
    with pytest.raises(ValueError, match='platform-required subject read'):
        bindings.validate_kind_requirements(changed, IOS, plan.reads)


def test_another_subjects_detail_cannot_supply_the_required_read(callback):  # noqa: F811
    plan = ios_plan(callback, CLEAR)
    claim = next(item for item in plan.obligations if item.kind == bgp.SESSION_ESTABLISHED)
    detail = next(read for read in plan.reads if read.read_id == bgp.NEIGHBOR_DETAIL_READ)
    declaration = bindings.read_for(IOS, detail.read_id, detail.cell)
    parameters = {'peer': '10.100.0.3'}
    other = ReadInstance.create(detail.device, IOS, detail.read_id, detail.cell, parameters,
                                declaration.command_for(parameters, detail.cell))
    changed = replace(claim, reads=tuple(other.read if ref == detail.read else ref for ref in claim.reads))
    with pytest.raises(ValueError, match='platform-required subject read'):
        bindings.validate_kind_requirements(changed, IOS, [*plan.reads, other])


@pytest.mark.parametrize('fields', [(), ('undeclared',), ('graceful_timer', 'graceful_timer')])
def test_invalid_mandatory_field_declarations_are_refused(fields):
    binding = replace(ios_bgp.BINDING, kind_fields={bgp.SESSION_ESTABLISHED: fields})
    with pytest.raises(ValueError, match='platform kind fields'):
        bindings._check_witnesses({('bgp', IOS): binding})


def test_self_consistent_bad_read_identity_raises_artifact_error():
    from ansible_collections.converg.verify.plugins.plugin_utils import artifact
    from test_artifact import a_body

    body = a_body()
    original = body['reads'][0]['read']
    altered = 'f' * 16
    body['reads'][0]['read'] = altered
    for claim in body['obligations']:
        claim['reads'] = [altered if ref == original else ref for ref in claim['reads']]
    for observation in body['observations']:
        if observation['read'] == original:
            observation['read'] = altered
    with pytest.raises(artifact.ArtifactError, match='identity does not match'):
        artifact._validate_body(body)
