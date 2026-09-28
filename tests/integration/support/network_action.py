# SPDX-License-Identifier: GPL-3.0-or-later
"""Test vendor action plugin: netcommon's network action, which runs modules in the worker."""

from ansible_collections.ansible.netcommon.plugins.action.network import (
    ActionModule as NetworkActionModule,
)


class ActionModule(NetworkActionModule):
    """Run the vendor module through netcommon, as the vendor's own action plugin does."""
