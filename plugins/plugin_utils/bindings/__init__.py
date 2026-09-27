# SPDX-License-Identifier: GPL-3.0-or-later
"""Explicit category and platform pairs, with their certified reads and intake."""
from ansible_collections.converg.verify.plugins.plugin_utils import categories, packs
from ansible_collections.converg.verify.plugins.plugin_utils.bindings import eos_bgp, ios_bgp
from ansible_collections.converg.verify.plugins.plugin_utils.contract import (
    Binding,
    ReadUnavailableError,
)
from ansible_collections.converg.verify.plugins.plugin_utils.packs.base import PackError

_MODULES = (ios_bgp, eos_bgp)


def _build_registry(modules) -> dict[tuple[str, str], Binding]:
    registry = {}
    owners = {}
    for module in modules:
        binding = module.BINDING
        key = (binding.category, binding.platform)
        if binding.category not in categories.REGISTRY:
            raise ValueError(f"binding {key!r} declares an unregistered category")
        if binding.platform not in packs.REGISTRY:
            raise ValueError(f"binding {key!r} declares an unregistered platform")
        if key in registry:
            raise ValueError(
                f"duplicate binding {key!r} declared by {owners[key]!r} and {module.__name__!r}")
        if any(adapter.platform != binding.platform for adapter in binding.adapters.values()):
            raise ValueError(f"binding {key!r} has an adapter for a different platform")
        if any(adapter.category.name != binding.category for adapter in binding.adapters.values()):
            raise ValueError(f"binding {key!r} has an adapter for a different category")
        registry[key] = binding
        owners[key] = module.__name__
    return registry


REGISTRY = _build_registry(_MODULES)


def _build_read_registry(registry):
    reads = {}
    owners = {}
    for binding in registry.values():
        for read in binding.reads:
            key = (binding.platform, read.read_id)
            if key in reads and reads[key].command != read.command:
                raise ValueError(
                    f"conflicting read {binding.platform}/{read.read_id} declared by "
                    f"{owners[key]!r} and {(binding.category, binding.platform)!r}"
                )
            # Different commands have their own diagnostic and independent guard.
            if (key in reads and reads[key].command == read.command
                    and reads[key] is not read):
                raise ValueError(
                    f"conflicting read identity for {binding.platform}/{read.read_id} declared by "
                    f"{owners[key]!r} and {(binding.category, binding.platform)!r}")
            if key not in reads:
                reads[key] = read
                owners[key] = (binding.category, binding.platform)
    # The category owning the namespace can appear before or after its consumers.
    for (platform, read_id), read in reads.items():
        if not any(binding.platform == platform and read_id.startswith(f"{binding.category}.")
                   and any(candidate is read for candidate in binding.reads)
                   for binding in registry.values()):
            raise ValueError(f"read {read_id!r} must start with its declaring category's prefix")
    return reads


_READ_REGISTRY = _build_read_registry(REGISTRY)


def declared() -> tuple[Binding, ...]:
    return tuple(REGISTRY.values())


def get(category, platform) -> Binding | None:
    return REGISTRY.get((category, platform))


def for_category(name) -> tuple[Binding, ...]:
    return tuple(binding for binding in declared() if binding.category == name)


def read(category, platform, cell):
    binding = get(category, platform)
    if binding is None:
        raise ReadUnavailableError(f"uncertified read cell or platform: {platform}, {cell!r}")
    return binding.read(cell)


def declared_read(platform, read_id):
    """Return the code's declaration for a read, or None if none exists."""
    return _READ_REGISTRY.get((platform, read_id))


def readable_cells():
    """Every cell any registered binding declares a certified read for."""
    return frozenset(read.cell for binding in declared() for read in binding.reads)


def normalize(platform, read_id, raw):
    declaration = declared_read(platform, read_id)
    if declaration is None:
        raise PackError(f"{packs.get(platform).pack_name} was asked for an unknown read {read_id!r}")
    return declaration.parse(raw)
