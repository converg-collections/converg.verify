# SPDX-License-Identifier: GPL-3.0-or-later
"""Neutral OSPF field vocabulary shared by the vendor OSPF parsers."""
from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from ipaddress import IPv4Address
from typing import Any

from ansible_collections.converg.verify.plugins.plugin_utils.addresses import is_canonical_ipv4
from ansible_collections.converg.verify.plugins.plugin_utils.contract import (
    ParseResult,
    Unreadable,
)
from ansible_collections.converg.verify.plugins.plugin_utils.packs.base import PackError

NEIGHBOR_READ = "ospf.neighbor"
INTERFACE_READ = "ospf.interface"

# RFC 2328 section 10.1 neighbor states, in the spelling the neutral records use.
STATES = frozenset({"FULL", "2WAY", "INIT", "EXSTART", "EXCHANGE", "LOADING", "DOWN", "ATTEMPT"})
ROLES = frozenset({"DR", "BDR", "DROTHER"})
NETWORK_TYPES = frozenset({"broadcast", "loopback"})
NO_ROUTER = "0.0.0.0"
_AREA_LIMIT = 2 ** 32


# Reasons an OSPF part carries, from the partial-read vocabulary.
UNKNOWN_WORD = "unknown_word"
UNPLACEABLE_LINE = "unplaceable_line"
# A part's text is one line or one word of device output, at most this long.
_TEXT_LIMIT = 200
# The printed shape of an interface name: letters, then a number. The OSPF reads
# key records by the name as the device printed it.
_INTERFACE_NAME = re.compile(r"[A-Za-z][A-Za-z-]*\d\S*")


class UnknownWord(PackError):
    """A device word outside the vocabulary admitted for one field.

    An unknown role, state or network type word is an unreadable field. It is
    never read as None, because None has its own meaning (the device printed no
    role) and a guess could turn a real counterexample into a pass. The parsers
    catch it for one record through `Record.word` and `Record.state`, which make
    that field an unreadable part with the reason unknown_word while every other
    record still verifies. A non-text or empty value stays a whole-read refusal.
    """

    def __init__(self, where: str, field: str, word: str) -> None:
        self.field = field
        self.word = word
        super().__init__(f"{where} has an unknown OSPF {field} {word!r}")


class UnreadText(PackError):
    """Device text after the last field of a line the parser reads.

    Each read line is read to its end. Text after the last field, in a rendering no
    capture shows, may carry a claim the parser never read, so it is never dropped.
    On a line whose fields belong to one record, the parser makes those fields an
    unreadable part with the reason unplaceable_line instead. This error is raised
    only where the line cannot be a part: a line that carries the record key, a
    count line a whole-block check reads, and a copy beside another copy of the
    same line.
    """

    def __init__(self, where: str, line: str, text: str) -> None:
        self.line = line
        self.text = text
        super().__init__(
            f"{where} has a malformed {line} line with unread trailing text {text!r}")


def word(raw: Any, table: dict[str, str], where: str, field: str) -> str:
    """Map one device word through its admitted table, or refuse it by name.

    A non-text or empty value is a structural break, refused as invalid. A text
    word missing from the table raises UnknownWord.
    """
    if not isinstance(raw, str) or not raw:
        raise PackError(f"{where} has an invalid OSPF {field} {raw!r}")
    if raw not in table:
        raise UnknownWord(where, field, raw)
    return table[raw]


def state(raw: Any, where: str, aliases: dict[str, str] | None = None) -> str:
    """Map a device state word to the neutral vocabulary, or refuse it.

    The eight RFC names are admitted, compared without case. A vendor spelling
    that is not an RFC name (EOS `2Ways`, `exchStart`) is admitted only through
    `aliases`, which holds words a capture printed. Any other word is refused,
    because the state is the claim field and a guessed alias could turn a real
    counterexample into a pass.
    """
    if not isinstance(raw, str) or not raw:
        raise PackError(f"{where} has an invalid OSPF state {raw!r}")
    if aliases is not None and raw in aliases:
        return aliases[raw]
    if raw.upper() in STATES:
        return raw.upper()
    raise UnknownWord(where, "state", raw)


def area(raw: Any, where: str) -> str:
    """Return an area id as a dotted quad. Accepts the decimal and dotted forms."""
    if isinstance(raw, str) and raw.isdigit() and raw.isascii() and int(raw) < _AREA_LIMIT:
        return str(IPv4Address(int(raw)))
    if is_canonical_ipv4(raw):
        return raw
    raise PackError(f"{where} has an invalid OSPF area {raw!r}")


def ipv4(raw: Any, where: str, field: str) -> str:
    if not is_canonical_ipv4(raw):
        raise PackError(f"{where} has an invalid {field} {raw!r}")
    return raw


def counter(raw: Any, where: str, field: str) -> int:
    if isinstance(raw, bool) or not isinstance(raw, int) or raw < 0:
        raise PackError(f"{where} has an invalid {field} {raw!r}")
    return raw


def neighbor_key(router_id: str, interface: str) -> str:
    """Return the neighbor subject key, `<router id>/<interface>`.

    An OSPF adjacency is per link, so two parallel links to one router are two
    records. The router id is a dotted quad and holds no slash, so the key splits
    on its first slash even when the interface name holds one.
    """
    return f"{router_id}/{interface}"


def duplicate_neighbor(router_id: str, interface: str, where: str) -> PackError:
    """Name a neighbor router id seen twice on one interface: a corrupt enumeration."""
    return PackError(f"{where}: duplicate neighbor {router_id} on {interface}")


def check_role(role: str | None, own: str, dr: str | None, bdr: str | None, where: str,
               printed: str) -> None:
    """Refuse a role that disagrees with the DR and BDR printed in the same read.

    `own` is the address or router id the role belongs to, in the same form as
    `dr` and `bdr`. A DR must be the DR, a BDR the BDR, a DROTHER neither, and no
    role (None) needs no elected DR. The role word and the addresses come from one
    device read, so a disagreement is refused rather than resolved by picking one.
    """
    if role is None:
        agrees = dr == NO_ROUTER
    elif role == "DR":
        agrees = own == dr
    elif role == "BDR":
        agrees = own == bdr
    else:
        agrees = own not in (dr, bdr)
    if not agrees:
        raise PackError(f"{where} has {printed} but the DR is {dr} and the BDR is {bdr}")


class _Unread:
    """The value of a field the parser could not read. It never reaches a record."""

    def __repr__(self) -> str:
        return "UNREAD"


UNREAD = _Unread()


def is_interface_key(key: Any) -> bool:
    """Say whether `key` is an interface name in the shape the OSPF reads print.

    This is the key domain of the interface reads: a part must name a record by
    the same printed name the header rule reads for readable records.
    """
    return isinstance(key, str) and _INTERFACE_NAME.fullmatch(key) is not None


def is_neighbor_key(key: Any) -> bool:
    """Say whether `key` is a neighbor key, `<router id>/<interface>`, as printed."""
    if not isinstance(key, str):
        return False
    router_id, slash, interface = key.partition("/")
    return bool(slash) and is_canonical_ipv4(router_id) and is_interface_key(interface)


def ospf_key(key: Any) -> bool:
    """The shared domain of adjacency, interface and process records."""
    return key == "process" or is_neighbor_key(key) or is_interface_key(key)


def closes_word(field: str, word: Any) -> str:
    return f"a capture that prints the {field} word {word!r}, which adds it to the word table"


def closes_line(line: str) -> str:
    return f"a capture that prints this rendering of the {line} line, which adds it to its grammar"


class Record:
    """The unreadable parts of one record, collected while its fields are read.

    The record key is read in full by the header rule before this is built. A part
    names the record fields it covers; `values` drops exactly those fields, so a
    record never carries a value for a field it could not read, and a field that
    is None still means the device printed nothing for it.
    """

    def __init__(self, key: str) -> None:
        self.key = key
        self.parts: list[Unreadable] = []

    @property
    def unread(self) -> frozenset[str]:
        return frozenset(name for part in self.parts for name in part.fields)

    def add(self, fields: Iterable[str], reason: str, text: str, closes: str) -> _Unread:
        self.parts.append(Unreadable(self.key, frozenset(fields), reason,
                                     text[:_TEXT_LIMIT], closes))
        return UNREAD

    def word(self, raw: Any, table: dict[str, str], where: str, field: str,
             fields: Iterable[str], closes: Mapping[str, str] | None = None) -> Any:
        """Map a word through its table, or make `fields` a part if the word is unknown."""
        try:
            return word(raw, table, where, field)
        except UnknownWord:
            closing = (closes or {}).get(raw) or closes_word(field, raw)
            return self.add(fields, UNKNOWN_WORD, f"{field}: {raw}", closing)

    def state(self, raw: Any, where: str, aliases: dict[str, str] | None = None) -> Any:
        """Map a state word, or make the state field a part if the word is unknown."""
        try:
            return state(raw, where, aliases)
        except UnknownWord:
            return self.add(("state",), UNKNOWN_WORD, f"state: {raw}", closes_word("state", raw))

    def values(self, record: dict, where: str) -> dict:
        """Return the record without its unread fields.

        A field left UNREAD outside every part is a parser fault, refused rather
        than published.
        """
        unread = self.unread
        values = {name: value for name, value in record.items() if name not in unread}
        if any(value is UNREAD for value in values.values()):
            raise PackError(f"{where} left a field unread outside its parts")
        return values


def result(records: dict[str, dict], parts: Iterable[Unreadable]) -> ParseResult:
    return ParseResult(records, tuple(parts))
