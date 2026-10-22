# SPDX-License-Identifier: GPL-3.0-or-later
"""Measure the vendor modules locally, with captured state and no device connection."""
import argparse
import json
import sys
from copy import deepcopy
from pathlib import Path
from unittest.mock import patch

from ansible.module_utils.basic import AnsibleModule
from ansible.module_utils.testing import patch_module_args


class Exit(Exception):
    pass


def finish(self, **result):
    raise Exit(result)


def fail(self, **result):
    raise RuntimeError(result)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--collections', type=Path, required=True)
    parser.add_argument('--platform', choices=['ios', 'eos'], required=True)
    parser.add_argument('--state', type=Path, required=True)
    parser.add_argument('--args', type=Path, required=True)
    args = parser.parse_args()
    sys.path.insert(0, str(args.collections))

    parameters = json.loads(args.args.read_text())
    namespace = 'cisco/ios' if args.platform == 'ios' else 'arista/eos'
    version = json.loads((args.collections / 'ansible_collections' / namespace / 'MANIFEST.json').read_text())['collection_info']['version']
    if args.platform == 'ios':
        from ansible_collections.ansible.netcommon.plugins.module_utils.network.common.rm_base.resource_module import (
            ResourceModule,
        )
        from ansible_collections.cisco.ios.plugins.modules import ios_vrf_address_family as module
        state = json.loads(args.state.read_text())
        connection = patch('ansible_collections.ansible.netcommon.plugins.module_utils.network.common.rm_base.'
                           'resource_module_base.get_resource_connection')
        facts = patch.object(ResourceModule, 'get_facts', side_effect=lambda *a, **kw: deepcopy(state))
    else:
        from ansible_collections.arista.eos.plugins.modules import eos_vrf as module
        connection = patch.object(module, 'load_config', return_value={'diff': None, 'session': 'offline'})
        facts = patch.object(module, 'run_commands', return_value=[args.state.read_text()])

    with (patch_module_args(parameters), patch.object(AnsibleModule, 'exit_json', finish),
          patch.object(AnsibleModule, 'fail_json', fail), connection as configured, facts, patch('time.sleep')):
        try:
            module.main()
        except Exit as exc:
            result = exc.args[0]
        if args.platform == 'ios':
            sent = configured.return_value.edit_config.call_args
            sent = sent.kwargs['candidate'] if sent else []
        else:
            sent = configured.call_args
            sent = sent.args[1] if sent else []
        assert sent == result['commands'], (sent, result)
        print(json.dumps({'collection_version': version, 'module': module.__name__, 'parameters': parameters,
                          'result': result, 'commands_sent': sent}, sort_keys=True))


if __name__ == "__main__":
    main()
