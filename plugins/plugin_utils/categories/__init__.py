# SPDX-License-Identifier: GPL-3.0-or-later
"""Intent catalogue, keyed by category rather than Ansible action."""
from ansible_collections.converg.verify.plugins.plugin_utils.categories import bgp

_MODULES = (bgp,)
REGISTRY = {module.CATEGORY.name: module.CATEGORY for module in _MODULES}


def _build_read_registry(registry):
    reads = {}
    owners = {}
    for category in registry.values():
        for read in category.reads:
            key = (read.platform, read.read_id)
            if key in reads and reads[key].command != read.command:
                raise ValueError(
                    f"conflicting read {read.platform}/{read.read_id} declared by "
                    f"{owners[key]!r} and {category.name!r}"
                )
            if key not in reads:
                reads[key] = read
                owners[key] = category.name
    return reads


_READ_REGISTRY = _build_read_registry(REGISTRY)


def declared_read(platform, read_id):
    """Return the code's declaration for a read, or None if none exists."""
    return _READ_REGISTRY.get((platform, read_id))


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


def readable_cells():
    """Every cell any registered category declares a certified read for."""
    return frozenset(read.cell for category in REGISTRY.values()
                     for read in category.reads)


def platform_for_pack(name):
    platforms = {"converg.verify.ios": "cisco.ios.ios", "converg.verify.eos": "arista.eos.eos"}
    if name not in platforms:
        raise ValueError("unknown certified pack")
    return platforms[name]
