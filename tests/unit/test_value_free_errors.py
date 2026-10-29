"""Invalid device and intent values cannot enter diagnostic messages."""
import json
import traceback

import pytest
from ansible_collections.converg.verify.plugins.plugin_utils import artifact, deciding
from ansible_collections.converg.verify.plugins.plugin_utils.bindings import (
    acl_fields,
    eos_lag,
    ios_lag,
    ios_ospf,
    lag_fields,
    ospf_fields,
    vrf_fields,
)
from test_molecule_live_replay import current_inputs
from test_structured_expected import clean_spool  # noqa: F401

CANARY = 'unpublishedvaluecanary'


def test_invalid_fact_value_never_reaches_replay_messages(caplog, capsys):
    stored = current_inputs('ios')
    table = {item['read'] for item in stored['plan']['reads'] if item['read_id'] == 'vrf.table'}
    for fragment in stored['fragments']:
        for observation in fragment['observations']:
            if observation['read'] in table:
                for acquisition in observation['rounds']:
                    for record in acquisition['value']['vrfs'].values():
                        record['description'] = CANARY
    result = deciding.reconcile(stored['plan'], stored['fragments'])
    assert 'INTEGRITY_FAILED' in result.codes
    assert 'invalid fact field description: (type str)' in result.summary
    assert CANARY not in result.summary
    assert CANARY not in json.dumps([item.to_dict() for item in result.findings])
    body, _ = deciding.build_body_and_counts(stored['plan'], stored['fragments'])
    with pytest.raises(artifact.ArtifactError) as caught:
        artifact.recomputed_result(result, body)
    assert CANARY not in str(caught.value)
    assert CANARY not in ''.join(traceback.format_exception(caught.value))
    assert CANARY not in caplog.text + str(capsys.readouterr())


@pytest.mark.parametrize('read', [
    lambda value: vrf_fields.host(value),
    lambda value: vrf_fields.interface_address(value, 24),
    lambda value: acl_fields.host('ipv4', value),
    lambda value: lag_fields.ios_member_duration(value, 'member duration'),
    lambda value: ospf_fields.area(value, 'area'),
    lambda value: ios_lag.parse_summary(value),
    lambda value: eos_lag.parse_port_channel(value),
    lambda value: ios_ospf.parse_neighbor_detail(value),
])
def test_parser_errors_do_not_quote_values(read):
    with pytest.raises(Exception) as caught:
        read(CANARY)
    assert not isinstance(caught.value, (AttributeError, TypeError)), str(caught.value)
    assert CANARY not in str(caught.value)
    assert CANARY not in ''.join(traceback.format_exception(caught.value))


def test_admitted_and_sealed_values_print_but_rejected_values_do_not(
        tmp_path, monkeypatch, caplog, capsys):
    """Synthetic projected BGP values exercise publication and replay on both sides."""
    from copy import deepcopy

    from test_deciding import PLAN, fragment
    from test_observed_values import published
    from test_row_outcomes import probe_inputs

    # The sealed session predicate and the admitted state explain the same finding.
    plan = deepcopy(PLAN)
    observed = fragment(state='Idle')
    result = published(tmp_path, monkeypatch, plan, [observed])
    session = next(item for item in plan['obligations'] if item['kind'] == 'bgp.session.established')
    state_row = next(row for row in session['rows'] if row['field'] == 'state')
    assert state_row['expected']['value'] == 'Established'
    finding = next(item for item in result.findings if item.obligation_id == session['obligation_id'])
    assert 'Established' in finding.detail and 'observed state: "Idle"' in finding.detail

    # A rejected state must not reach any public diagnostic or exception chain.
    for acquisition in observed['observations'][0]['rounds']:
        acquisition['value']['neighbors']['10.100.0.2']['state'] = CANARY
    refused = deciding.reconcile(plan, [observed])
    assert 'INTEGRITY_FAILED' in refused.codes
    assert CANARY not in refused.summary
    assert CANARY not in json.dumps([item.to_dict() for item in refused.findings])
    body, _ = deciding.build_body_and_counts(plan, [observed])
    with pytest.raises(artifact.ArtifactError) as caught:
        artifact.recomputed_result(refused, body)
    assert CANARY not in ''.join(traceback.format_exception(caught.value))
    assert CANARY not in caplog.text + str(capsys.readouterr())

    # This proof detail specifically exercises the restored expectation renderer.
    sealed, admitted = probe_inputs(monkeypatch, 'conditional_proven')
    proven = deciding.reconcile(sealed, [admitted])
    assert proven.status == 'PASS'
    assert any("remote_as in [65002]; equals 'Established'" in item.detail
               for item in proven.findings)
