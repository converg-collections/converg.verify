# SPDX-License-Identifier: GPL-3.0-or-later
"""Expose the installed module's argument spec only when intake needs it."""

from copy import deepcopy
from types import SimpleNamespace


def __getattr__(name):
    if name == "K8sSpec":
        from ansible_collections.kubernetes.core.plugins.modules.k8s import argspec

        return SimpleNamespace(argument_spec=argspec())
    if name == "PatchSpec":
        from ansible_collections.kubernetes.core.plugins.modules.k8s_json_patch import (
            AUTH_ARG_SPEC,
            JSON_PATCH_ARGS,
            WAIT_ARG_SPEC,
        )

        return SimpleNamespace(argument_spec={**deepcopy(AUTH_ARG_SPEC), **deepcopy(WAIT_ARG_SPEC), **deepcopy(JSON_PATCH_ARGS)})
    raise AttributeError(name)
