# SPDX-License-Identifier: GPL-3.0-or-later
"""Measure the shipped IOS task with the vendor config class on captured state."""
import json
import os
import subprocess
import sys
from copy import deepcopy
from pathlib import Path

import pytest
import yaml
from ansible_collections.converg.verify.plugins.plugin_utils import planning
from jinja2 import Environment, StrictUndefined
from test_seal_logic import HOSTVARS
from test_vrf_categories import task

ROOT = Path(__file__).resolve().parents[2]
EXAMPLE = ROOT / 'extensions/molecule'
BEFORE = ROOT / 'tests/unit/fixtures/molecule-2026-10-21/ios_af_before.json'
COLLECTIONS = Path(os.environ.get('CONVERG_VENDOR_COLLECTIONS', Path.home() / '.ansible/collections'))


def ios_args():
    inventory = yaml.safe_load((EXAMPLE / 'vrf-ios-xe/inventory.yml').read_text())
    variables = inventory['all']['children']['vrf_device']['hosts']['router-01']
    source = (EXAMPLE / 'vrf-one-device/tasks/ios.yml').read_text()
    rendered = Environment(undefined=StrictUndefined).from_string(source).render(variables)
    tasks = yaml.safe_load(rendered)
    return next(task['cisco.ios.ios_vrf_address_family'] for task in tasks
                if 'cisco.ios.ios_vrf_address_family' in task)


def measure(tmp_path, params, state):
    arguments = tmp_path / 'arguments.json'
    arguments.write_text(json.dumps(params))
    before = tmp_path / 'before.json'
    before.write_text(json.dumps(state))
    process = subprocess.run(
        [sys.executable, str(ROOT / 'tests/unit/vendor_vrf_harness.py'), '--collections', str(COLLECTIONS),
         '--platform', 'ios', '--args', str(arguments), '--state', str(before)],
        capture_output=True, text=True, timeout=30, check=False)
    assert process.returncode == 0, process.stdout + process.stderr
    return json.loads(process.stdout)


def test_the_shipped_ios_family_task_is_idempotent(tmp_path):
    result = measure(tmp_path, ios_args(), json.loads(BEFORE.read_text()))
    assert result['result']['changed'] is False, result
    assert result['commands_sent'] == [], result


@pytest.mark.parametrize('missing', ['exports', 'imports'])
def test_the_ios_task_still_repairs_a_missing_target(tmp_path, missing):
    state = json.loads(BEFORE.read_text())
    targets = state[0]['address_families'][0]['route_target']
    value = targets.pop(missing)[0]['rt_value']
    result = measure(tmp_path, ios_args(), state)
    assert result['result']['changed'] is True, result
    assert result['commands_sent'] == ['vrf definition CV_A', 'address-family ipv4 unicast',
                                       f'route-target {missing[:-1]} {value}']


def test_the_task_form_keeps_the_same_verified_intent():
    params = ios_args()
    original = deepcopy(params)
    for targets in original['config'][0]['address_families'][0]['route_target'].values():
        targets[0].pop('stitching', None)
    before = planning.build_plan([task('ios', 'vrf_address_family', original)], HOSTVARS)
    after = planning.build_plan([task('ios', 'vrf_address_family', params)], HOSTVARS)
    assert after.obligations == before.obligations
    assert {item.kind for item in after.obligations} == {'vrf_af.active', 'vrf_af.route_targets'}
    assert not [item for item in after.coverage if item['disposition'] == 'unclaimed']
    stitching = [item for item in after.coverage if (item['path'] or '').endswith('.stitching')]
    assert len(stitching) == 2
    assert {item['path'] for item in stitching} == {
        'config[0].address_families[0].route_target.exports[0].stitching',
        'config[0].address_families[0].route_target.imports[0].stitching',
    }
    # Explicit false selects ordinary targets, which the merged task already verifies.
    assert all(item['disposition'] == 'verified' and item['reason'] is None for item in stitching)
    assert [item for item in after.coverage if item not in stitching] == before.coverage
