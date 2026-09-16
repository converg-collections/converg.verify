# SPDX-License-Identifier: GPL-3.0-or-later
"""Select platform packs without exposing vendor details to the core."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol


class PackError(Exception):
    """A pack could not normalize the device output it was given."""


@dataclass(frozen=True)
class Read:
    """One read-only command and the identifier used to normalize its result."""

    read_id: str
    command: str


class Pack(Protocol):
    """The vendor-neutral surface implemented by every platform pack."""

    platform: str
    name: str
    version: str
    read_module: str

    def plan_reads(self, obligations: object) -> list[Read]: ...

    def normalize(self, read_id: str, raw: str) -> dict: ...


def for_platform(platform: str) -> Pack | None:
    """Return the pack for an Ansible network OS value, if one exists."""
    from ansible_collections.converg.verify.plugins.plugin_utils.packs import eos, ios

    for pack in (ios.PACK, eos.PACK):
        if pack.platform == platform:
            return pack
    return None


def supported_platforms() -> tuple[str, ...]:
    """Return every admitted Ansible network OS value."""
    from ansible_collections.converg.verify.plugins.plugin_utils.packs import eos, ios

    return (ios.PACK.platform, eos.PACK.platform)
