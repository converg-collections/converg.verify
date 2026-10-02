# SPDX-License-Identifier: GPL-3.0-or-later
"""Intent catalogue, keyed by category rather than Ansible action."""
from ansible_collections.converg.verify.plugins.plugin_utils.categories import bgp

_MODULES = (bgp,)


def _build_registry(modules):
    registry = {}
    for module in modules:
        category = module.CATEGORY
        for kind in category.kinds:
            if not kind.name.startswith(f"{category.name}."):
                raise ValueError(
                    f"claim kind {kind.name!r} must start with its category's prefix {category.name!r}")
        registry[category.name] = category
    return registry


REGISTRY = _build_registry(_MODULES)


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
