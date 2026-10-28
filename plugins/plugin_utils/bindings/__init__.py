# SPDX-License-Identifier: GPL-3.0-or-later
"""Explicit category and platform pairs, with their certified reads and intake."""
from inspect import Parameter, signature

from ansible_collections.converg.verify.plugins.plugin_utils import categories, packs
from ansible_collections.converg.verify.plugins.plugin_utils.bindings import (
    eos_acl,
    eos_acl_attachment,
    eos_advertisement,
    eos_bgp,
    eos_lag,
    eos_ospf,
    eos_vrf,
    ios_acl,
    ios_acl_attachment,
    ios_bgp,
    ios_lag,
    ios_ospf,
    ios_vrf,
    openshift_advertisement,
)
from ansible_collections.converg.verify.plugins.plugin_utils.contract import (
    Binding,
    Cell,
    ReadUnavailableError,
    Role,
)
from ansible_collections.converg.verify.plugins.plugin_utils.packs.base import PackError

_MODULES = (
    ios_bgp, eos_bgp, ios_ospf, eos_ospf, ios_acl, eos_acl, ios_acl_attachment, eos_acl_attachment, ios_lag, eos_lag,
    openshift_advertisement, eos_advertisement, ios_vrf, ios_vrf.AF, ios_vrf.INTERFACE, eos_vrf, eos_vrf.INTERFACE,
)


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


def _check_witnesses(registry):
    for binding in registry.values():
        category = categories.REGISTRY[binding.category]
        sources = {source.name: source for source in binding.witnesses}
        if len(sources) != len(binding.witnesses):
            raise ValueError("duplicate witness source")
        for source in binding.witnesses:
            if not any(f.name == source.name and f.role is Role.WITNESS for f in category.fields):
                raise ValueError("witness source must name a witness field")
            if source.anchor_read is not None and not any(
                    r.read_id == source.anchor_read
                    for r in packs.get(binding.platform).shared_reads):
                raise ValueError("epoch witness anchor must be a shared read of its platform")
            if not source.resets_on_leaving and not any(
                    f.role is Role.COUNTER and f.refutes_stability for f in category.fields):
                raise ValueError("record-age witness needs a refuting counter")
        for read in binding.reads:
            if not set(read.witnesses) <= sources.keys():
                raise ValueError("read names an undeclared witness source")
        kinds = {kind.name: kind for kind in category.kinds}
        for name, extra in binding.kind_reads.items():
            if name not in kinds or any(not any(
                    other.platform == binding.platform and any(r.read_id == rid for r in other.reads)
                    for other in registry.values()) for rid in extra):
                raise ValueError("platform kind reads name an undeclared kind or read")
        for kind in category.kinds:
            required = kind.reads + binding.kind_reads.get(kind.name, ())
            for cell in {r.cell for r in binding.reads}:
                reads = {id(r): r for other in registry.values() if other.platform == binding.platform
                         for r in other.reads if r.cell == cell and r.read_id in required}
                names = [name for read in reads.values() for name in read.witnesses]
                if len(names) != len(set(names)):
                    raise ValueError("a kind has more than one read for a witness name")


REGISTRY = _build_registry(_MODULES)


def _build_read_registry(registry):
    reads = {}
    owners = {}
    for binding in registry.values():
        for read in binding.reads:
            key = (binding.platform, read.read_id, read.cell)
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
    for platform, declaration in packs.REGISTRY.items():
        for read in declaration.shared_reads:
            if not read.read_id.startswith("platform."):
                raise ValueError(f"shared read {read.read_id!r} must start with platform.")
            if read.cell != Cell() or read.enumerates or read.witnesses:
                raise ValueError("shared read must have an empty cell, no enumeration and no witnesses")
            if not callable(read.schema):
                raise ValueError("shared read needs a declared evidence schema")  # noqa: TRY004
            key = (platform, read.read_id, read.cell)
            if key in reads:
                raise ValueError(f"shared read {read.read_id!r} collides with a binding read")
            reads[key] = read
            owners[key] = ("platform", platform)
    # The category owning the namespace can appear before or after its consumers.
    for (platform, read_id, cell), read in reads.items():
        if owners[(platform, read_id, cell)] == ("platform", platform):
            continue
        if not any(binding.platform == platform and read_id.startswith(f"{binding.category}.")
                   and any(candidate is read for candidate in binding.reads)
                   for binding in registry.values()):
            raise ValueError(f"read {read_id!r} must start with its declaring category's prefix")
        # A read without its own key domain takes its namespace category's. A read that
        # declares a wider one, such as printed names, keeps it. Set once, here.
        if read.key_domain is None:
            owner = categories.REGISTRY.get(read_id.split(".", 1)[0])
            if owner is not None:
                object.__setattr__(read, "key_domain", owner.key_domain)
    return reads


_READ_REGISTRY = _build_read_registry(REGISTRY)
_check_witnesses(REGISTRY)


def _check_kind_reads(category_registry, registry):
    """Every read a claim kind names is declared by some binding, or is a shared platform read."""
    declared_ids = {read.read_id for binding in registry.values() for read in binding.reads}
    for category in category_registry.values():
        for kind in category.kinds:
            for read_id in kind.reads:
                if read_id not in declared_ids and not read_id.startswith("platform."):
                    raise ValueError(
                        f"claim kind {kind.name!r} names read {read_id!r}, which no binding declares")

    for binding in registry.values():
        category = category_registry.get(binding.category)
        if category is None:
            continue
        named = {rid for kind in category.kinds for rid in kind.reads + binding.kind_reads.get(kind.name, ())}
        for other in registry.values():
            for read in other.reads:
                if other.platform == binding.platform and read.read_id in named and not callable(read.schema):
                    raise ValueError(f"read {read.read_id} needs a declared evidence schema")


def accepts_parts(decoder):
    parameters = signature(decoder).parameters
    return ("unreadable" in parameters or any(
        parameter.kind is Parameter.VAR_KEYWORD for parameter in parameters.values()))


def _check_consumed_reads(category_registry, registry):
    for binding in registry.values():
        category = category_registry[binding.category]
        named = {read_id for kind in category.kinds
                 for read_id in kind.reads + binding.kind_reads.get(kind.name, ())}
        for read in binding.reads:
            if (read.read_id in named and read.key_domain is not category.key_domain
                    and not accepts_parts(category.decode)):
                raise ValueError(
                    f"{category.name} consumes {read.read_id} but its decoder does not accept parts")


_check_kind_reads(categories.REGISTRY, REGISTRY)
_check_consumed_reads(categories.REGISTRY, REGISTRY)


def declared() -> tuple[Binding, ...]:
    return tuple(REGISTRY.values())


def get(category, platform) -> Binding | None:
    return REGISTRY.get((category, platform))


def for_category(name) -> tuple[Binding, ...]:
    return tuple(binding for binding in declared() if binding.category == name)


def read_for(platform, read_id, cell):
    """Return the declaration of one read in one cell on a platform, from any binding.

    A claim kind may consume a read another category declares, so the lookup is by
    platform and read id, never by the consuming category.
    """
    for binding in declared():
        if binding.platform == platform:
            try:
                return binding.read(read_id, cell)
            except ReadUnavailableError:
                continue
    if read_id.startswith("platform.") and cell == Cell() and platform in packs.REGISTRY:
        shared = next((r for r in packs.get(platform).shared_reads if r.read_id == read_id), None)
        if shared is not None:
            return shared
    raise ReadUnavailableError(f"uncertified read cell or platform: {platform}, {cell!r}")


def witness_source(platform, read_id, cell, name):
    for binding in declared():
        if binding.platform == platform:
            for read in binding.reads:
                if read.read_id == read_id and read.matches(cell) and read.certified and name in read.witnesses:
                    return next((source for source in binding.witnesses if source.name == name), None)
    return None


def require_cell(category, platform, cell):
    """Refuse a category, platform and cell that no binding reads."""
    binding = get(category, platform)
    if binding is None or not binding.covers(cell):
        raise ReadUnavailableError(f"uncertified read cell or platform: {platform}, {cell!r}")


def declared_read(platform, read_id, cell=None):
    """Resolve a literal before a template; omitted cells retain the first declaration."""
    candidates = [read for (owner, name, _cell), read in _READ_REGISTRY.items()
                  if owner == platform and name == read_id]
    return next((read for read in sorted(candidates, key=lambda r: bool(r.parameters))
                 if cell is None or read.matches(cell)), None)


def readable_cell(cell):
    return any(read.matches(cell) for read in _READ_REGISTRY.values())


def readable_cells():
    """Every cell any registered binding declares a certified read for."""
    return frozenset(read.cell for binding in declared() for read in binding.reads) | frozenset(
        read.cell for declaration in packs.REGISTRY.values() for read in declaration.shared_reads)


def normalize(platform, read_id, raw, cell=None):
    declaration = declared_read(platform, read_id, cell)
    if declaration is None:
        raise PackError(f"{packs.get(platform).pack_name} was asked for an unknown read {read_id!r}")
    return declaration.parse(raw)
