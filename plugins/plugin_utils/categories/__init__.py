# SPDX-License-Identifier: GPL-3.0-or-later
"""Intent catalogue, keyed by category rather than Ansible action."""
from ansible_collections.converg.verify.plugins.plugin_utils.contract import PreservationSpec
from ansible_collections.converg.verify.plugins.plugin_utils.kit.registration import ManifestError
from ansible_collections.converg.verify.plugins.plugin_utils.manifest import category_modules

_MODULES = category_modules()


def _build_registry(modules):
    registry = {}
    for module in modules:
        category = module.CATEGORY
        if category.name in registry:
            raise ManifestError("duplicate_category_owner")
        if not isinstance(category.preservation, PreservationSpec):
            raise TypeError("category needs a preservation spec")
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
