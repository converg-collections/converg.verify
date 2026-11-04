# SPDX-License-Identifier: GPL-3.0-or-later
"""Frozen registration records for the transition from existing modules."""
from collections.abc import Callable
from dataclasses import dataclass


class ManifestError(ValueError):
    """A value-free registration or freshness failure."""


@dataclass(frozen=True)
class LegacyService:
    """Delay module imports until their registry asks, preserving import cycles.

    Each generated loader contains explicit imports and returns a cached tuple.
    No module discovery or name lookup happens at runtime.
    """

    category_loader: Callable
    binding_loader: Callable
    platform_loader: Callable

    @property
    def category_modules(self):
        return self.category_loader()

    @property
    def binding_modules(self):
        return self.binding_loader()

    @property
    def platform_modules(self):
        return self.platform_loader()


def check_owners(category_modules, binding_modules, platform_modules):
    """M1: one declaration per category, action and platform/read/cell identity.

    Several bindings may consume the same Read object. Its namespace binding
    owns it once; consumers do not become additional owners.
    """
    categories, actions, reads, owners = set(), set(), {}, set()
    for module in category_modules:
        name = module.CATEGORY.name
        if name in categories:
            raise ManifestError("duplicate_category_owner")
        categories.add(name)

    def action(name):
        if name in actions:
            raise ManifestError("duplicate_action_owner")
        actions.add(name)

    def read_identity(platform, read, owner):
        key = (platform, read.read_id, read.cell)
        if key in reads and reads[key] is not read:
            raise ManifestError("duplicate_read_identity")
        reads[key] = read
        if owner:
            if key in owners:
                raise ManifestError("duplicate_read_owner")
            owners.add(key)

    for module in binding_modules:
        binding = module.BINDING
        for name in binding.adapters:
            action(name)
        for read in binding.reads:
            read_identity(binding.platform, read, read.read_id.startswith(binding.category + "."))
    for module in platform_modules:
        platform = module.PLATFORM
        for name in platform.read_only_actions:
            action(name)
        for read in platform.shared_reads:
            read_identity(platform.platform, read, True)
    if reads.keys() != owners:
        raise ManifestError("missing_read_owner")
