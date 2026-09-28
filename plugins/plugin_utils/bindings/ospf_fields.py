# SPDX-License-Identifier: GPL-3.0-or-later
"""Neutral OSPF field vocabulary shared by the vendor OSPF parsers."""
from __future__ import annotations

from ipaddress import IPv4Address
from typing import Any

from ansible_collections.converg.verify.plugins.plugin_utils.addresses import is_canonical_ipv4
from ansible_collections.converg.verify.plugins.plugin_utils.packs.base import PackError

NEIGHBOR_READ = "ospf.neighbor"
INTERFACE_READ = "ospf.interface"

# RFC 2328 section 10.1 neighbor states, in the spelling the neutral records use.
STATES = frozenset({"FULL", "2WAY", "INIT", "EXSTART", "EXCHANGE", "LOADING", "DOWN", "ATTEMPT"})
ROLES = frozenset({"DR", "BDR", "DROTHER"})
NETWORK_TYPES = frozenset({"broadcast", "loopback"})
NO_ROUTER = "0.0.0.0"
_AREA_LIMIT = 2 ** 32


class UnknownWord(PackError):
    """A device word outside the vocabulary admitted for one field.

    An unknown role, state or network type word is an unreadable field. It is
    never read as None, because None has its own meaning (the device printed no
    role) and a guess could turn a real counterexample into a pass. Until the
    contract carries partial reads, the whole read is refused and this error names
    the field and the word. When partial reads exist, a parser catches this error
    for one record and reports that field as unreadable with the reason
    unknown_word, while every other record still verifies.
    """

    def __init__(self, where: str, field: str, word: str) -> None:
        self.field = field
        self.word = word
        super().__init__(f"{where} has an unknown OSPF {field} {word!r}")


class UnreadText(PackError):
    """Device text after the last field of a line the parser reads.

    Each read line is read to its end. Text after the last field, in a rendering no
    capture shows, may carry a claim the parser never read, so it is never dropped.
    Until the contract carries partial reads, the whole read is refused and this
    error names the line and the text. When partial reads exist, it maps to an
    unreadable field, as UnknownWord does.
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
