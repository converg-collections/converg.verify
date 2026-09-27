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
        if any(read.platform != binding.platform for read in binding.reads):
            raise ValueError(f"binding {key!r} has a read for a different platform")
        if any(admission.platform != binding.platform for admission in binding.admissions):
            raise ValueError(f"binding {key!r} has an admission for a different platform")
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
            key = (read.platform, read.read_id)
            if key in reads and reads[key].command != read.command:
                raise ValueError(
                    f"conflicting read {read.platform}/{read.read_id} declared by "
                    f"{owners[key]!r} and {(binding.category, binding.platform)!r}"
                )
            if key in owners:
                prior = registry[owners[key]]
                if prior.normalize is not binding.normalize:
                    raise ValueError(
                        f"conflicting normalizer for read {read.platform}/{read.read_id} declared by "
                        f"{owners[key]!r} and {(binding.category, binding.platform)!r}")
            if key not in reads:
                reads[key] = read
                owners[key] = (binding.category, binding.platform)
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


def owner(platform, read_id) -> Binding | None:
    """Use the first read declaration retained by the shared read registry."""
    declaration = declared_read(platform, read_id)
    return next((binding for binding in declared()
                 if any(read is declaration for read in binding.reads)), None)


def normalize(platform, read_id, raw):
    binding = owner(platform, read_id)
    if binding is None:
        raise PackError(f"{packs.get(platform).pack_name} was asked for an unknown read {read_id!r}")
    return binding.normalize(read_id, raw)
