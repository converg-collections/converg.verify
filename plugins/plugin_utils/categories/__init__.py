# SPDX-License-Identifier: GPL-3.0-or-later
"""Intent catalogue, keyed by category rather than Ansible action."""
from ansible_collections.converg.verify.plugins.plugin_utils.categories import bgp

_MODULES = (bgp,)
REGISTRY = {module.CATEGORY.name: module.CATEGORY for module in _MODULES}


def modules():
    """Return the explicitly registered category modules in declaration order."""
    return _MODULES


def get(name):
    try:
        return REGISTRY[name]
    except (KeyError, TypeError) as error:
        raise ValueError(f"unknown intent category {name!r}") from error


def names():
    return tuple(sorted(REGISTRY))
