"""Build module arguments with the installed vendors' real argument specs."""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any

import pytest
from ansible.module_utils.common.arg_spec import ArgumentSpecValidator

VENDOR_COLLECTIONS = Path.home() / ".ansible" / "collections"
if str(VENDOR_COLLECTIONS) not in sys.path:
    sys.path.insert(0, str(VENDOR_COLLECTIONS))


def _validated(payload: dict[str, Any], vendor: str) -> dict[str, Any]:
    try:
        if vendor == "ios":
            from ansible_collections.cisco.ios.plugins.module_utils.network.ios.argspec.bgp_global.bgp_global import (
                Bgp_globalArgs,
            )
        elif vendor == "eos_af":
            from ansible_collections.arista.eos.plugins.module_utils.network.eos.argspec.bgp_address_family.bgp_address_family import (
                Bgp_afArgs as Bgp_globalArgs,
            )
        else:
            from ansible_collections.arista.eos.plugins.module_utils.network.eos.argspec.bgp_global.bgp_global import (
                Bgp_globalArgs,
            )
    except ModuleNotFoundError as error:
        pytest.skip(f"the {vendor} vendor collection is not installed: {error}")

    result = ArgumentSpecValidator(Bgp_globalArgs.argument_spec).validate(payload)
    if result.error_messages:
        raise ValueError("; ".join(result.error_messages))
    return result.validated_parameters


def ios_args(payload: dict[str, Any]) -> dict[str, Any]:
    """Return cisco.ios arguments after alias and default processing."""
    return _validated(payload, "ios")


def eos_args(payload: dict[str, Any]) -> dict[str, Any]:
    """Return arista.eos arguments after alias and default processing."""
    return _validated(payload, "eos")


def eos_af_args(payload: dict[str, Any]) -> dict[str, Any]:
    """Return arista.eos address family arguments after alias and default processing."""
    return _validated(payload, "eos_af")
