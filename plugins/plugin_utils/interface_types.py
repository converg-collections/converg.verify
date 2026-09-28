# SPDX-License-Identifier: GPL-3.0-or-later
"""Neutral declaration types for per-platform interface name tables.

The tables themselves are platform declarations and live beside the platform
packs. `interfaces.py` reads them; nothing here names a vendor.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

_N = r"(?:0|[1-9]\d*)"


def slot_number(max_slashes: int, *, subinterface: bool = True,
                channel: bool = False) -> re.Pattern:
    """Number grammar `N[/N...][:N][.N]` with no leading zero in any component.

    `channel` admits one `:N` channel-group suffix (a channelized serial port).
    """
    group = rf"(?::{_N})?" if channel else ""
    tail = rf"(?:\.{_N})?" if subinterface else ""
    return re.compile(rf"{_N}(?:/{_N}){{0,{max_slashes}}}{group}{tail}")


LOGICAL_NUMBER = re.compile(_N)
BUNDLE_NUMBER = re.compile(rf"{_N}(?:\.{_N})?")


@dataclass(frozen=True)
class InterfaceType:
    """One interface type of one platform.

    `spelling_capture` is a committed capture that prints the canonical spelling.
    `abbreviation_capture` is a committed capture that prints the abbreviated form
    of one interface. `abbreviation_pair` is the committed capture, read in the same
    device session, that prints the same interface in its canonical form; together
    they tie the abbreviation to the type. Each entry certifies its first
    abbreviation only; another short form stays uncertified until a capture prints
    it. `certifies` names the capture that closes the gap still open for this
    entry. `source` names the document the entry was taken from.
    """

    canonical: str
    abbreviations: tuple[str, ...]
    number: re.Pattern
    spelling_capture: str | None = None
    abbreviation_capture: str | None = None
    abbreviation_pair: str | None = None
    certifies: str = ""
    source: str = ""

    def __post_init__(self) -> None:
        if (self.abbreviation_capture is None) != (self.abbreviation_pair is None):
            raise ValueError(f"{self.canonical}: an abbreviation capture needs its canonical "
                             "pair from the same session")
        if self.abbreviation_capture is not None and not self.abbreviations:
            raise ValueError(f"{self.canonical}: an abbreviation capture with no abbreviation")


@dataclass(frozen=True)
class NameTable:
    """Every interface type one platform declares."""

    platform: str
    types: tuple[InterfaceType, ...]
