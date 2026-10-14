"""Run VRF capture cases through the unchanged verification role and persistent RPC.

Only configuration modules and device transport are fixtures. The installed vendor
argspec, callback, seal, observation, decision, evidence and enforcement are real.
"""
import hashlib
import json
import shutil
from pathlib import Path

import pytest
from ansible_collections.converg.verify.plugins.plugin_utils import adapters
from test_persistent_replay_integration import SUPPORT, VENDOR_COLLECTIONS, _replay, run_playbook

FIXTURES = Path(__file__).resolve().parents[1] / 'unit/fixtures'
OLD = 'vrf-captures-2026-09-28/'
NEW = 'vrf-captures-2026-10-07/'
IOS_TABLE = OLD + 'LI1__ios__018__LI1-02-show-vrf-detail.txt'
EOS_TABLE = OLD + 'LE1__eos__059__LE1-01-show-vrf-json.txt'


def af_args(**extra):
    return {'config': [{'name': 'CV_A', 'address_families': [{'afi': 'ipv4', 'safi': 'unicast', **extra}]}], 'state': 'merged'}


def global_args(vendor, name, **extra):
    return {'config': {'vrfs': [{'name': name, **extra}]} if vendor == 'ios' else [{'name': name, **extra}], 'state': 'merged'}


CASES = [
    ('ios-rd-pass', 'ios', 'vrf_global', global_args('ios', 'CV_A', rd='65001:101'), 'PASS'),
    ('ios-rd-fail', 'ios', 'vrf_global', global_args('ios', 'CV_A', rd='65001:999'), 'FAIL'),
    ('ios-absent', 'ios', 'vrf_global', global_args('ios', 'CV_Z'), 'FAIL'),
    ('eos-present', 'eos', 'vrf_global', global_args('eos', 'CV_A'), 'PASS'),
    ('eos-absent', 'eos', 'vrf_global', global_args('eos', 'CV_Z'), 'FAIL'),
    ('ios-member', 'ios', 'vrf_interfaces', {'config': [{'name': 'lo101', 'vrf_name': 'CV_A'}], 'state': 'merged'}, 'PASS'),
    ('ios-wrong-member', 'ios', 'vrf_interfaces', {'config': [{'name': 'Loopback101', 'vrf_name': 'CV_B'}], 'state': 'merged'}, 'FAIL'),
    ('ios-default', 'ios', 'vrf_interfaces', {'config': [{'name': 'GigabitEthernet2'}], 'state': 'replaced'}, 'PASS'),
    ('eos-member', 'eos', 'vrf', {'name': 'CV_A', 'interfaces': ['Loopback101'], 'state': 'present'}, 'PASS'),
    ('eos-default', 'eos', 'vrf', {'name': 'default', 'interfaces': ['Ethernet1'], 'state': 'present'}, 'PASS'),
    ('eos-wrong-member', 'eos', 'vrf', {'name': 'CV_B', 'interfaces': ['Loopback101'], 'state': 'present'}, 'FAIL'),
    ('af-active', 'ios', 'vrf_address_family', af_args(), 'PASS'),
    ('af-inactive', 'ios', 'vrf_address_family', af_args(afi='ipv6'), 'FAIL'),
    ('af-targets', 'ios', 'vrf_address_family', af_args(route_target={'both_options': [{'rt_value': '65000:9'}]}), 'FAIL'),
    ('af-maps', 'ios', 'vrf_address_family', af_args(import_config={'ipv4': {'unicast': {'map': 'CV_MAP2', 'limit': 1000}}},
       export={'map': 'CV_EXP', 'ipv4': {'unicast': {'map': 'CV_EXP2', 'prefix': 1000}}}), 'PASS'),
    ('ios-legacy', 'ios', 'vrf', {'name': 'CV_A', 'rd': '65001:101', 'state': 'present'}, 'PASS'),
]


@pytest.fixture()
def vrf_replay(tmp_path):
    for replay in _replay(tmp_path, direct_execution=True):
        collections = tmp_path / 'collections/ansible_collections'
        for namespace, vendor, modules in [('cisco', 'ios', ('vrf_global', 'vrf_address_family', 'vrf_interfaces', 'vrf')),
                                            ('arista', 'eos', ('vrf_global', 'vrf'))]:
            for module in modules:
                adapter = adapters.for_action(f'{namespace}.{vendor}.{vendor}_{module}')
                if module != 'vrf':
                    relative = f'plugins/module_utils/network/{vendor}/argspec/{module}/{module}.py'
                    destination = collections / namespace / vendor / relative
                    destination.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copyfile(VENDOR_COLLECTIONS / namespace / vendor / relative, destination)
                stub = ('from ansible.module_utils.basic import AnsibleModule\n'
                        f'from {adapter.argspec_module} import {adapter.argspec_class}\n'
                        'def main():\n'
                        f'    module = AnsibleModule(argument_spec={adapter.argspec_class}.argument_spec, supports_check_mode=True)\n'
                        '    module.exit_json(changed=True)\n'
                        'if __name__ == "__main__":\n    main()\n')
                (collections / namespace / vendor / f'plugins/modules/{vendor}_{module}.py').write_text(stub)
        connection = (SUPPORT / 'capture_replay.py').read_text()
        start = connection.index('        expected, filename = CAPTURES[self._network_os]')
        end = connection.index('        delay =', start)
        connection = connection[:start] + '        filename = json.loads(os.environ["CONVERG_VRF_CAPTURES"])[command]\n' + connection[end:]
        plugin_dir = tmp_path / 'vrf-connection'
        plugin_dir.mkdir()
        (plugin_dir / 'capture_replay.py').write_text(connection)
        replay.environment['ANSIBLE_CONNECTION_PLUGINS'] = str(plugin_dir)
        yield replay


@pytest.mark.parametrize('name,vendor,module,args,status', CASES, ids=[case[0] for case in CASES])
def test_vrf_captures_through_real_role(vrf_replay, name, vendor, module, args, status):
    paths = {'show vrf detail': IOS_TABLE, 'show vrf | json': EOS_TABLE,
        'show ip interface': OLD + 'LI4__ios__018__LI4-a-16-show-ip-interface.txt',
        'show ip interface | json': OLD + 'LE1__eos__072__LE1-14-show-ip-interface-json.txt',
        'show running-config | section ^interface': NEW + 'interfaces-ios.txt',
        'show running-config section ^interface': NEW + 'interfaces-eos.txt'}
    if name.endswith('default'):
        command = 'show running-config | section ^interface' if vendor == 'ios' else 'show running-config section ^interface'
        paths[command] = NEW + f'default-interfaces-{vendor}.txt'
    if name == 'af-maps':
        paths['show vrf detail'] = NEW + 'vr1-d_0.txt'
    vrf_replay.environment['CONVERG_VRF_CAPTURES'] = json.dumps(paths)

    def transform(playbook, root):
        fqcn = f"{'cisco' if vendor == 'ios' else 'arista'}.{vendor}.{vendor}_{module}"
        playbook[0]['tasks'] = [{'name': name, fqcn: args}]

    run = run_playbook(vrf_replay, vendor=vendor, scenario=name, transform=transform, preservation=True)
    published = json.loads((run.root / 'published.json').read_text())
    assert published['status'] == status, run.output
    assert run.process.returncode == (0 if status == 'PASS' else 2), run.output
    if status == 'FAIL':
        assert published['failure_codes'] == ['STATE_MISMATCH'], published
    assert published == json.loads((run.run / 'verdict.json').read_text())
    artifact = run.root / 'evidence' / published['artifact']['filename']
    assert hashlib.sha256(artifact.read_bytes()).hexdigest() == published['artifact']['body_sha256']
    evidence = json.loads(artifact.read_text())
    assert evidence['result']['status'] == status
    assert evidence['obligations'] and evidence['observations']
    assert not any(item['status'] == 'HEALTHY_AT_READ' and item['category'] in ('vrf', 'vrf_af')
                   for item in evidence['preservation']['findings'])
    calls = [json.loads(line) for line in (run.root / 'rpc.jsonl').read_text().splitlines()]
    for call in calls:
        assert call['sha256'] == hashlib.sha256((FIXTURES / paths[call['command']]).read_bytes()).hexdigest()
