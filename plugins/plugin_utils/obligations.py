# SPDX-License-Identifier: GPL-3.0-or-later
"""Derive obligation groups through the intent category catalogue."""
from ansible_collections.converg.verify.plugins.plugin_utils.categories import get


def derive(intents):
    groups = {}
    from ansible_collections.converg.verify.plugins.plugin_utils.contract import AssertionSet
    from ansible_collections.converg.verify.plugins.plugin_utils.engine import validate_assertions

    for item in intents:
        if isinstance(item, AssertionSet):
            try:
                validate_assertions(get(item.category), item)
            except ValueError as error:
                raise ObligationDerivationError(str(error)) from error
        groups.setdefault(getattr(item, "category", "bgp"), []).append(item)
    return [row for name, items in groups.items() for row in get(name).omega(items)]


from ansible_collections.converg.verify.plugins.plugin_utils.categories.bgp import (
    DEVICE_DEADLINE_SECONDS,
    INITIAL_WAIT_SECONDS,
    IPV4_UNICAST_ACTIVE,
    NEIGHBOR_ABSENT,
    NEIGHBOR_CONFIGURED,
    PROCESS_PRESENT,
    READ_TIMEOUT_SECONDS,
    REQUIRED_CONSECUTIVE_SAMPLES,
    SAMPLE_INTERVAL_SECONDS,
    SESSION_ADMIN_DOWN,
    SESSION_ESTABLISHED,
    SESSION_NOT_ESTABLISHED,
    ObligationDerivationError,
    ObligationIdCollision,
    _identifier,
    for_device,
)

__all__ = [
    'DEVICE_DEADLINE_SECONDS', 'INITIAL_WAIT_SECONDS', 'IPV4_UNICAST_ACTIVE',
    'NEIGHBOR_ABSENT', 'NEIGHBOR_CONFIGURED', 'PROCESS_PRESENT', 'READ_TIMEOUT_SECONDS',
    'REQUIRED_CONSECUTIVE_SAMPLES', 'SAMPLE_INTERVAL_SECONDS', 'SESSION_ADMIN_DOWN',
    'SESSION_ESTABLISHED', 'SESSION_NOT_ESTABLISHED', 'ObligationDerivationError',
    'ObligationIdCollision', '_identifier', 'derive', 'for_device',
]
