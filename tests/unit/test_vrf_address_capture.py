# SPDX-License-Identifier: GPL-3.0-or-later
"""Rebuilt L3 arguments store only validated addresses, never configuration text."""
import json

import pytest
from ansible_collections.converg.verify.plugins.plugin_utils import (
    adapters,
    adapting,
    planning,
    spool,
)
from test_capture_arguments import callback, make_result, records, spool_text  # noqa: F401
from test_vrf_categories import captures
from vrf_address_support import ADDRESS, l3_args, run_addresses

MARKER = 'PLANTED-RC-9f1e'


@pytest.mark.parametrize('vendor', ['ios', 'eos'])
@pytest.mark.parametrize('rebuilt', [False, True])
def test_running_config_never_reaches_any_stored_surface(callback, monkeypatch, tmp_path, vendor, rebuilt):  # noqa: F811
    fqcn = f'{"cisco" if vendor == "ios" else "arista"}.{vendor}.{vendor}_l3_interfaces'
    adapter = adapters.for_action(fqcn)
    assert adapter is not None
    assert adapting.may_hold_device_secrets(adapter) is False
    args = {**l3_args(ipv4=[{'address': '10.201.1.1/24' if vendor == 'ios' else '10.202.1.1/24'}]),
            'running_config': MARKER}
    payload = None if rebuilt else {'changed': True, 'invocation': {'module_args': args}}
    callback.v2_runner_on_ok(make_result(fqcn, args, payload))
    record = records()[-1]
    assert record['args_available']
    assert MARKER not in json.dumps(record) and MARKER not in spool_text()
    assert adapter.withhold_invalid(record['fields']) == record['fields']
    spool.close_run()
    record['host'] = vendor + '-01'
    outcome = run_addresses(monkeypatch, tmp_path / 'observe', [record], captures(vendor))
    assert outcome.result.status == 'PASS', outcome.result.summary
    assert ADDRESS in {item.kind for item in outcome.plan.obligations}
    leaf = next(item for item in outcome.plan.coverage if item['path'] == 'running_config')
    assert leaf['reason'] == 'no_reader_for_leaf'
    for path in tmp_path.rglob('*'):
        if path.is_file():
            assert MARKER.encode() not in path.read_bytes(), path
    evidence = next((tmp_path / 'observe' / 'written').glob('*.json'))
    assert json.loads(evidence.read_text())['result']['status'] == 'PASS'
    assert MARKER not in outcome.result.summary


@pytest.mark.parametrize('vendor', ['ios', 'eos'])
def test_rebuilt_invalid_address_drops_value_and_names_path(callback, vendor):  # noqa: F811
    fqcn = f'{"cisco" if vendor == "ios" else "arista"}.{vendor}.{vendor}_l3_interfaces'
    adapter = adapters.for_action(fqcn)
    assert adapter is not None
    assert adapting.may_hold_device_secrets(adapter) is False
    callback.v2_runner_on_ok(make_result(fqcn, l3_args(ipv4=[{'address': MARKER}])))
    record = records()[-1]
    assert record['args_available']
    assert record['fields']['invalid'] == ['config[0].ipv4[0].address']
    assert adapter.withhold_invalid(record['fields']) == record['fields']
    assert MARKER not in json.dumps(record) and MARKER not in spool_text()
    plan = planning.build_plan([record], {'device-01': {'ansible_network_os': adapter.platform}})
    assert not plan.obligations
