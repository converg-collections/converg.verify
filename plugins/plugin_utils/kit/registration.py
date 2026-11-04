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
