# SPDX-License-Identifier: GPL-3.0-or-later
"""Explicit certified platform declarations and their pack implementations."""

from __future__ import annotations

from ansible_collections.converg.verify.plugins.plugin_utils.contract import Platform
from ansible_collections.converg.verify.plugins.plugin_utils.packs import eos, ios, openshift
from ansible_collections.converg.verify.plugins.plugin_utils.packs.base import Pack, PackError

__all__ = [
    "REGISTRY",
    "Pack",
    "PackError",
    "canonical",
    "for_action",
    "for_pack",
    "for_platform",
    "get",
    "names",
    "read_only_actions",
    "supported_platforms",
]

_MODULES = (ios, eos, openshift)


def _build_registry(modules) -> dict[str, Platform]:
    registry = {}
    names = set()
    pack_names = set()
    prefixes = set()
    for module in modules:
        declaration = module.PLATFORM
        if module.PACK.declaration is not declaration:
            raise ValueError(f"pack does not use its platform declaration: {declaration.platform!r}")
        for name in (declaration.platform, *declaration.aliases):
            if name in names:
                raise ValueError(f"duplicate platform name or alias {name!r}")
            names.add(name)
        if declaration.pack_name in pack_names:
            raise ValueError(f"duplicate certified pack name {declaration.pack_name!r}")
        if declaration.module_prefix in prefixes:
            raise ValueError(f"duplicate platform module prefix {declaration.module_prefix!r}")
        pack_names.add(declaration.pack_name)
        prefixes.add(declaration.module_prefix)
        registry[declaration.platform] = declaration
    return registry


REGISTRY = _build_registry(_MODULES)


def get(platform: str) -> Platform:
    """Return a canonical platform declaration, refusing unknown platforms."""
    try:
        return REGISTRY[platform]
    except (KeyError, TypeError) as error:
        raise ValueError(f"unknown platform (type {type(platform).__name__})") from error


def names() -> tuple[str, ...]:
    return tuple(sorted(REGISTRY))


def for_pack(pack_name: str) -> Platform:
    """Return the declaration that owns a certified pack name."""
    by_pack = {declaration.pack_name: declaration for declaration in REGISTRY.values()}
    try:
        return by_pack[pack_name]
    except KeyError as error:
        raise ValueError("unknown certified pack") from error


def canonical(name: str) -> str | None:
    """Resolve a canonical name or alias with the existing whitespace handling."""
    name = str(name).strip()
    return next((declaration.platform for declaration in REGISTRY.values()
                 if name in (declaration.platform, *declaration.aliases)), None)


def for_action(action: str) -> Platform | None:
    """Use the longest declared module prefix that matches an action."""
    return max((declaration for declaration in REGISTRY.values()
                if action.startswith(declaration.module_prefix)),
               key=lambda declaration: len(declaration.module_prefix), default=None)


def read_only_actions() -> frozenset[str]:
    return frozenset(action for declaration in REGISTRY.values()
                     for action in declaration.read_only_actions)


def for_platform(platform: str) -> Pack | None:
    """Return the pack for an Ansible network OS value, if one exists."""
    return next((module.PACK for module in _MODULES
                 if module.PLATFORM.platform == platform), None)


def supported_platforms() -> tuple[str, ...]:
    """Return every admitted Ansible network OS value."""
    return tuple(REGISTRY)
