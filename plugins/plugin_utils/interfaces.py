# SPDX-License-Identifier: GPL-3.0-or-later
"""Canonical interface names, shared by every domain.

Interface names are subject keys (VRF membership, ACL attachment, LAG members) and
scope predicates (OSPF). Modules pass names through as the task wrote them and
devices print both long and short forms, so both sides are canonicalized here
before they meet. A form this module does not recognise raises
`InterfaceNameError`; callers turn it into their own refusal (`AdapterFieldError`
at intake, `PackError` at parse). Nothing is ever guessed.

Accepted forms, per declared interface type:
- the canonical type name in any letter case, because no two canonical names on
  one platform differ only by case;
- an abbreviation exactly as the device prints it;
- the same abbreviation in lower case, when exactly one type claims that
  spelling. An exact abbreviation always wins over a fold: IOS prints `vl` for
  vasileft and `Vl` for Vlan, so `vl110` is vasileft110, never Vlan110.

One optional space between type and number is accepted, as a CLI accepts it.
Number components with a leading zero are refused, because the device would print
a different name. Partial type names other than the declared abbreviations are
refused: whether a CLI prefix is unambiguous depends on the device's full type
list, which no table here holds.

The per-platform tables are declarations beside the platform packs. Every entry
names its source document, records the committed captures that certify it, and
`certification` reports whether the form a name arrived in is backed by one.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

from ansible_collections.converg.verify.plugins.plugin_utils import packs
from ansible_collections.converg.verify.plugins.plugin_utils.interface_types import (
    InterfaceType,
    NameTable,
)
from ansible_collections.converg.verify.plugins.plugin_utils.packs import (
    eos_interfaces,
    ios_interfaces,
)

_SPLIT = re.compile(r"(?P<kind>[A-Za-z][A-Za-z-]*?) ?(?P<number>\d.*)")


class InterfaceNameError(ValueError):
    """An interface name is in a form this module does not recognise."""


class UnknownInterfaceType(InterfaceNameError):
    """A well-formed name whose type is in no declared table entry.

    The name has the shape `<letters><number>`, but no type of the platform table
    claims the letters. This is the case the partial-read contract turns
    into an unreadable part on the subject that listed the name, so parsers can
    tell it apart from a malformed name. `kind` is the type text as printed.
    """

    def __init__(self, platform: str, name: str, kind: str) -> None:
        self.platform = platform
        self.name = name
        self.kind = kind
        super().__init__(f"{platform} interface name (type {type(name).__name__}) is not recognised: no declared "
                         f"interface type (type {type(kind).__name__})")


@dataclass(frozen=True)
class Certification:
    """Whether the form a name arrived in is backed by a committed capture."""

    canonical: str
    certified: bool
    capture: str | None
    needs: str
    pair: str | None = None


def _build(tables: tuple[NameTable, ...]) -> dict[str, NameTable]:
    registry = {}
    for name_table in tables:
        where = name_table.platform
        if where in registry:
            raise ValueError(f"duplicate interface name table for {where!r}")
        folded = [entry.canonical.lower() for entry in name_table.types]
        if len(set(folded)) != len(folded):
            raise ValueError(f"{where}: canonical names collide ignoring case")
        exact = [a for entry in name_table.types for a in entry.abbreviations]
        if len(set(exact)) != len(exact):
            raise ValueError(f"{where}: abbreviations collide")
        if {a.lower() for a in exact} & set(folded):
            raise ValueError(f"{where}: an abbreviation is another type's canonical name")
        registry[where] = name_table
    return registry


_REGISTRY = _build((ios_interfaces.TABLE, eos_interfaces.TABLE))


def _table(platform: object) -> NameTable:
    resolved = packs.canonical(platform) if isinstance(platform, str) else None
    if resolved is None or resolved not in _REGISTRY:
        raise InterfaceNameError(f"no interface name table for platform (type {type(platform).__name__})")
    return _REGISTRY[resolved]


def _resolve(platform: object, name: object) -> tuple[InterfaceType, str, str]:
    """Return (type, number, form), form being "canonical", "abbreviation" or "folded"."""
    name_table = _table(platform)
    where = name_table.platform
    if not isinstance(name, str):
        raise InterfaceNameError(f"{where} interface name (type {type(name).__name__}) is not text")
    match = _SPLIT.fullmatch(name)
    if match is None:
        raise InterfaceNameError(f"{where} interface name (type {type(name).__name__}) is not recognised")
    kind, number = match["kind"], match["number"]
    found = [(entry, "canonical") for entry in name_table.types if kind == entry.canonical]
    found += [(entry, "abbreviation") for entry in name_table.types
              if kind in entry.abbreviations]
    if not found:
        lower = kind.lower()
        found = [(entry, "folded") for entry in name_table.types
                 if lower == entry.canonical.lower()
                 or kind in {a.lower() for a in entry.abbreviations}]
    if not found:
        raise UnknownInterfaceType(where, name, kind)
    if len(found) > 1:
        types = ", ".join(item[0].canonical for item in found)
        raise InterfaceNameError(f"{where} interface name (type {type(name).__name__}) is ambiguous: {types}")
    entry, form = found[0]
    if entry.number.fullmatch(number) is None:
        raise InterfaceNameError(
            f"{where} interface name (type {type(name).__name__}) has an invalid {entry.canonical} number")
    # A device never prints the space form, so it is an intake form like a fold.
    return entry, number, "folded" if " " in name else form


def well_formed(name: object) -> bool:
    """Whether `name` has the shape a device prints for an interface: type letters,
    then a number, with no space. It says nothing about whether the type is declared.

    This is the shape rule `canonical` applies before it looks up the type, so a
    name of an undeclared type that passes it is the `UnknownInterfaceType` case.
    """
    return (isinstance(name, str) and not any(ch.isspace() for ch in name)
            and _SPLIT.fullmatch(name) is not None)


def canonical(platform: object, name: object) -> str:
    """Return the canonical form of an interface name, or raise InterfaceNameError."""
    entry, number = _resolve(platform, name)[:2]
    return entry.canonical + number


def certification(platform: object, name: object) -> Certification:
    """Say whether the form `name` arrived in is backed by a committed capture.

    A case-folded or spaced form (`ethernet1`, `lo101`) is something a task writes, never a
    device rendering, so no read capture certifies it. It needs a module run that
    sends the folded form and a read that prints the canonical name. A certified
    abbreviation names both captures: `capture` prints the short form and `pair`,
    read in the same session, prints the canonical name.
    """
    entry, number, form = _resolve(platform, name)
    if form == "folded":
        return Certification(entry.canonical + number, False, None,
                             f"a module run that sends {name!r} and a read that prints "
                             f"{entry.canonical + number!r}")
    pair = None
    if form == "abbreviation":
        # A capture certifies the one short form it prints: the entry's first.
        printed = name[:len(name) - len(number)]
        certified = entry.abbreviation_capture is not None and printed == entry.abbreviations[0]
        capture = entry.abbreviation_capture if certified else None
        pair = entry.abbreviation_pair if certified else None
    else:
        capture = entry.spelling_capture
    return Certification(entry.canonical + number, capture is not None, capture,
                         "" if capture is not None else entry.certifies, pair)


def table(platform: object) -> NameTable:
    """The declared table of one platform, for reports and tests."""
    return _table(platform)
