"""Run a real vendor resource module through netcommon's direct execution, without a device.

The module's configuration class is replaced so no connection is opened. Everything
else is the vendor's and ansible-core's own code: the module's AnsibleModule call with
its argument spec and constraints, netcommon's in-worker execution, and the result
formatting that builds or omits `invocation`.
"""

from __future__ import annotations

import copy
import importlib
from types import SimpleNamespace
from typing import Any

import pytest
import vendor_shapes  # noqa: F401  (puts the installed vendor collections on sys.path)
from ansible.module_utils import basic

MODULES = {
    "cisco.ios.ios_bgp_global": "ansible_collections.cisco.ios.plugins.modules.ios_bgp_global",
    "arista.eos.eos_bgp_global": "ansible_collections.arista.eos.plugins.modules.eos_bgp_global",
}


def run_module(action: str, args: dict[str, Any], *, request_invocation: bool,
               device_hook=None) -> dict[str, Any]:
    """Return the module result exactly as netcommon's direct execution hands it back.

    request_invocation seeds the flag ansible-core 2.21 reads from the module
    arguments, as a netcommon release that passed it through would. Earlier
    releases ignore it and always return `invocation`.
    """
    try:
        from ansible_collections.ansible.netcommon.plugins.action.network import (
            ActionModule as NetworkAction,
        )
        module = importlib.import_module(MODULES[action])
    except ModuleNotFoundError as error:
        pytest.skip(f"the vendor collections are not installed: {error}")

    class Configuration:
        def __init__(self, ansible_module) -> None:
            self.module = ansible_module

        def execute_module(self) -> dict[str, Any]:
            if device_hook is not None:
                device_hook(self.module)
            return {"changed": False}

    module.Bgp_global = Configuration
    if hasattr(module, "_raw_result"):
        del module._raw_result
    action_stub = SimpleNamespace(
        _task=SimpleNamespace(action=action, args=copy.deepcopy(args)),
        _update_module_args=lambda _name, _args, _vars: None,
    )
    NetworkAction._patch_update_module(action_stub, module, {}, "device")
    basic._PARSED_MODULE_ARGS = {"_ansible_inject_invocation": True} if request_invocation else None
    try:
        return NetworkAction._exec_module(action_stub, module)
    finally:
        basic._PARSED_MODULE_ARGS = None
