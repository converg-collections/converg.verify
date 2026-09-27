# SPDX-License-Identifier: GPL-3.0-or-later
"""Shared pack types without imports from the platform registry."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol

from ansible_collections.converg.verify.plugins.plugin_utils.contract import Platform


class PackError(Exception):
    """A pack could not normalize the device output it was given."""


class Pack(Protocol):
    """The vendor-neutral surface implemented by every platform pack."""

    declaration: Platform
    platform: str
    name: str
    version: str
    read_module: str


@dataclass(frozen=True)
class PlatformPack:
    """Expose pack metadata from its single platform declaration."""

    declaration: Platform

    @property
    def platform(self) -> str:
        return self.declaration.platform

    @property
    def name(self) -> str:
        return self.declaration.pack_name

    @property
    def version(self) -> str:
        return self.declaration.version

    @property
    def read_module(self) -> str:
        return self.declaration.read_module
