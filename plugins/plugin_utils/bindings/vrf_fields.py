# SPDX-License-Identifier: GPL-3.0-or-later
"""Neutral VRF field forms shared by the vendor VRF parsers and, later, the adapters.

Pure functions. Each raises `FieldFormError` on a form it does not recognise; a
parser turns that into `PackError`, an adapter into `AdapterFieldError`.

Route distinguishers and route targets share one value grammar (RFC 4364 section
4.2 and RFC 4360 section 4, the three administrator types):
- type 0: `ASN:NN`, a 2-byte AS number and a 4-byte assigned number;
- type 1: `A.B.C.D:NN`, an IPv4 address and a 2-byte assigned number;
- type 2: `ASN:NN`, a 4-byte AS number above 65535 and a 2-byte assigned number.
A 4-byte AS number written in asdot (`1.10:100`) is converted to asplain
(`65546:100`), which is the same value. Numbers with a leading zero are refused,
because the device would print a different string. Route targets drop the `RT:`
prefix IOS prints in `show vrf detail`.

Prefixes are returned in `ipaddress` canonical text (network address, IPv6
compressed lower case). A host address becomes /32 or /128. A netmask or a
contiguous wildcard mask becomes a length; a non-contiguous wildcard raises
`NonContiguousWildcard`, which a caller that can hold a raw wildcard catches.

None of these forms is certified by a device capture yet; the RT form with the
`RT:` prefix is seen only in published Genie samples.
"""
from __future__ import annotations

import re
from collections.abc import Callable
from ipaddress import (
    IPv4Address,
    IPv4Network,
    IPv6Network,
    ip_address,
    ip_interface,
    ip_network,
)
from typing import TypeVar

from ansible_collections.converg.verify.plugins.plugin_utils import interfaces
from ansible_collections.converg.verify.plugins.plugin_utils.interfaces import (
    InterfaceNameError,
    UnknownInterfaceType,
)
from ansible_collections.converg.verify.plugins.plugin_utils.packs.base import PackError

T = TypeVar("T")

_TWO_BYTE = 0xFFFF
_FOUR_BYTE = 0xFFFFFFFF
_NUMBER = r"(?:0|[1-9]\d*)"
_ASPLAIN = re.compile(rf"(?P<asn>{_NUMBER}):(?P<nn>{_NUMBER})")
_ASDOT = re.compile(rf"(?P<high>{_NUMBER})\.(?P<low>{_NUMBER}):(?P<nn>{_NUMBER})")
_IPV4 = re.compile(rf"(?P<ip>{_NUMBER}(?:\.{_NUMBER}){{3}}):(?P<nn>{_NUMBER})")
_RT_PREFIX = "RT:"
_LENGTH = re.compile(r"/(?:0|[1-9]\d*)$")

# The VRF read ids. Nothing registers them yet.
DETAIL_READ = "vrf.detail"
TABLE_READ = "vrf.table"
INTERFACES_READ = "vrf.interfaces"
CONNECTED_READ = "vrf.connected"
CONNECTED6_READ = "vrf.connected6"
# The IOS address and line-protocol reads. The IPv6 id follows the `vrf.connected6`
# pattern. Both ids are provisional until the reads are registered.
IP_INTERFACE_READ = "vrf.ip_interface"
IP_INTERFACE6_READ = "vrf.ip_interface6"


class FieldFormError(ValueError):
    """A VRF field value is in a form this module does not recognise."""


class NonContiguousWildcard(FieldFormError):
    """A wildcard mask has no prefix length because its bits are not contiguous."""


def _extended_value(raw: object, what: str) -> str:
    if not isinstance(raw, str):
        raise FieldFormError(f"{what} {raw!r} is not text")
    match = _IPV4.fullmatch(raw)
    if match is not None:
        try:
            address = IPv4Address(match["ip"])
        except ValueError as error:
            raise FieldFormError(f"{what} {raw!r} has an invalid IPv4 administrator") from error
        if int(match["nn"]) > _TWO_BYTE:
            raise FieldFormError(f"{what} {raw!r}: an IPv4 administrator allows a 2-byte number")
        return f"{address}:{int(match['nn'])}"
    match = _ASDOT.fullmatch(raw)
    if match is not None:
        high, low = int(match["high"]), int(match["low"])
        if high > _TWO_BYTE or low > _TWO_BYTE:
            raise FieldFormError(f"{what} {raw!r} has an invalid asdot AS number")
        return _as_value(high * 65536 + low, int(match["nn"]), raw, what)
    match = _ASPLAIN.fullmatch(raw)
    if match is not None:
        return _as_value(int(match["asn"]), int(match["nn"]), raw, what)
    raise FieldFormError(f"{what} {raw!r} is not ASN:NN or A.B.C.D:NN")


def _as_value(asn: int, nn: int, raw: str, what: str) -> str:
    if asn > _FOUR_BYTE:
        raise FieldFormError(f"{what} {raw!r} has an AS number above 4 bytes")
    if asn > _TWO_BYTE and nn > _TWO_BYTE:
        raise FieldFormError(f"{what} {raw!r}: a 4-byte AS number allows a 2-byte number")
    if nn > _FOUR_BYTE:
        raise FieldFormError(f"{what} {raw!r} has an assigned number above 4 bytes")
    return f"{asn}:{nn}"


def route_distinguisher(raw: object) -> str:
    """Canonical RD string. `<not set>` is not an RD; callers map it to None first."""
    return _extended_value(raw, "route distinguisher")


def route_target(raw: object) -> str:
    """Canonical route target, with an IOS `RT:` prefix removed."""
    if isinstance(raw, str) and raw.startswith(_RT_PREFIX):
        raw = raw[len(_RT_PREFIX):]
    return _extended_value(raw, "route target")


def _network(text: str, what: str) -> IPv4Network | IPv6Network:
    try:
        return ip_network(text, strict=True)
    except ValueError as error:
        raise FieldFormError(f"{what} {text!r} is not a network prefix") from error


def prefix(raw: object) -> str:
    """Canonical `network/length`. Host bits set are refused: that is an address.

    The length must be a decimal number; `ipaddress` would otherwise read a
    dotted mask after the slash, and read a wildcard as a host mask.
    """
    if not isinstance(raw, str) or _LENGTH.search(raw) is None:
        raise FieldFormError(f"prefix {raw!r} has no decimal length")
    return str(_network(raw, "prefix"))


def host(raw: object) -> str:
    """A host address as a /32 or /128 prefix."""
    if not isinstance(raw, str):
        raise FieldFormError(f"host address {raw!r} is not text")
    try:
        address = ip_address(raw)
    except ValueError as error:
        raise FieldFormError(f"host address {raw!r} is not an IP address") from error
    return f"{address}/{address.max_prefixlen}"


def _leading_ones(value: int) -> int | None:
    """Length of a 32-bit mask made of leading ones then zeros, else None."""
    inverted = value ^ _FOUR_BYTE
    if inverted & (inverted + 1):
        return None
    return 32 - inverted.bit_length()


def _dotted_value(text: object, what: str) -> int:
    if not isinstance(text, str) or not _dotted(text):
        raise FieldFormError(f"{what} {text!r} is not a dotted quad")
    return int(IPv4Address(text))


def from_mask(address: object, mask: object) -> str:
    """Prefix from an IPv4 network address and a dotted netmask (`255.255.255.0`)."""
    length = _leading_ones(_dotted_value(mask, "netmask"))
    if length is None:
        raise FieldFormError(f"netmask {mask!r} is not contiguous")
    return str(_network(f"{_dotted_address(address)}/{length}", "prefix"))


def from_wildcard(address: object, wildcard: object) -> str:
    """Prefix from an address and a wildcard mask whose bits are contiguous."""
    length = _leading_ones(_dotted_value(wildcard, "wildcard") ^ _FOUR_BYTE)
    if length is None:
        raise NonContiguousWildcard(
            f"wildcard {wildcard!r} is not contiguous and has no prefix length")
    return str(_network(f"{_dotted_address(address)}/{length}", "prefix"))


def _dotted_address(address: object) -> str:
    if not isinstance(address, str) or not _dotted(address):
        raise FieldFormError(f"address {address!r} is not a dotted quad")
    return address


def interface_address(address: object, length: object) -> str:
    """An interface address with its length, host bits kept: `10.201.1.1/24`."""
    if not isinstance(address, str) or isinstance(length, bool) or not isinstance(length, int):
        raise FieldFormError(f"interface address {address!r}/{length!r} is not address and length")
    try:
        value = ip_interface(f"{address}/{length}")
    except ValueError as error:
        raise FieldFormError(f"interface address {address}/{length} is invalid") from error
    if str(value.ip) != address:
        raise FieldFormError(f"interface address {address!r} is not in canonical form")
    return str(value)


def connected_prefix(address_with_length: object) -> str:
    """The network an interface address sits in: `10.201.1.1/24` gives `10.201.1.0/24`."""
    if not isinstance(address_with_length, str) or _LENGTH.search(address_with_length) is None:
        raise FieldFormError(f"interface address {address_with_length!r} has no decimal length")
    try:
        return str(ip_interface(address_with_length).network)
    except ValueError as error:
        raise FieldFormError(f"interface address {address_with_length!r} is invalid") from error


class ImportSlotConflict(FieldFormError):
    """A task names two different import route-maps for one address family."""


def ipv4_unicast_import(import_config: object) -> dict | None:
    """Fold the two IOS module spellings of the ipv4 unicast import route-map.

    IOS 17.06 keeps one import route-map per address family: `import map NAME` and
    `import ipv4 unicast map NAME` write one device object and the later line
    wins (VRF captures `LI5__ios__006` and `LI5__ios__007`, 2026-09-28). `ios_vrf_address_family` expresses it as `import_config.map`
    (the plain spelling) or `import_config.ipv4.unicast` (`map`, `limit`,
    `allow_evpn`), under the ipv4 unicast family. Both become the one attribute
    `import_ipv4_unicast` in the device form: `map`, then `limit_or_prefix` and
    `allow_evpn` only when the task expressed them. The device prints a default
    limit (`prefix limit: 1000`) for a map set without one; an unexpressed key is
    left out, so it is never compared.

    Returns None when the task expresses nothing for the slot, and only the keys
    it expressed otherwise. The same name in both spellings is one value. Two different names are a contradiction in the task:
    `ImportSlotConflict`, which the adapter turns into `AdapterFieldError`.
    """
    if import_config is None:
        return None
    if not isinstance(import_config, dict):
        raise FieldFormError(f"import_config {import_config!r} is not a mapping")
    plain = import_config.get("map")
    unicast = (import_config.get("ipv4") or {}).get("unicast") or {}
    if not isinstance(unicast, dict):
        raise FieldFormError(f"import_config.ipv4.unicast {unicast!r} is not a mapping")
    named = unicast.get("map")
    for value in (plain, named):
        if value is not None and (not isinstance(value, str) or not value):
            raise FieldFormError(f"import route-map name {value!r} is not text")
    if plain is not None and named is not None and plain != named:
        raise ImportSlotConflict(
            "IOS keeps one import route-map per address family; the task names "
            f"{plain} and {named}")
    name = named if named is not None else plain
    value: dict = {} if name is None else {"map": name}
    if unicast.get("limit") is not None:
        value["limit_or_prefix"] = unicast["limit"]
    if unicast.get("allow_evpn") is not None:
        value["allow_evpn"] = unicast["allow_evpn"]
    return value or None


def _dotted(text: str) -> bool:
    try:
        return str(IPv4Address(text)) == text
    except ValueError:
        return False


def checked(where: str, function: Callable[..., T], *args: object) -> T:
    """Call a canonicalizer from a parser; a refused form becomes a PackError."""
    try:
        return function(*args)
    except (FieldFormError, InterfaceNameError) as error:
        raise PackError(f"{where}: {error}") from error


_TEXT_LIMIT = 200
UNKNOWN_TYPE_CLOSES = "a capture that prints the type, added to the platform's interface table"


class UnknownInterfacePart(PackError):
    """An interface name whose type no table declares, on a subject whose key was read.

    Once VRF reads carry unreadable parts, an unknown interface type is an
    unreadable part on the subject that printed it (reason `uncertified_name`),
    never a whole-read failure. VRF reads do not carry parts yet, so this still refuses the whole read,
    like any PackError. It carries what the conversion needs: the subject `key`
    (the record that listed the name, or the printed name itself when the name
    is the subject key), the `fields` left unread (None for the whole record), the
    printed `word`, the exact device `text` (at most 200 characters) and what
    `closes` the gap.
    """

    reason = "uncertified_name"

    def __init__(self, where: str, error: UnknownInterfaceType, *, key: str,
                 fields: tuple[str, ...] | None, text: str) -> None:
        if not key:
            raise ValueError("an unknown interface type needs the key of its subject")
        if fields is not None and not fields:
            raise ValueError("an unknown interface type needs the fields it leaves unread")
        self.key = key
        self.fields = None if fields is None else frozenset(fields)
        self.word = error.name
        self.text = text[:_TEXT_LIMIT]
        self.closes = UNKNOWN_TYPE_CLOSES
        unread = "the whole record" if fields is None else ", ".join(sorted(self.fields))
        super().__init__(f"{where}: {error}; {unread} of {key} not read until {self.closes}")


def interface(platform: str, name: object, where: str, *, key: str | None = None,
              fields: tuple[str, ...] | None = None, text: str | None = None) -> str:
    """Canonical interface name for a parser, or PackError.

    A name of an undeclared type raises `UnknownInterfacePart` naming the subject
    `key` and the `fields` it leaves unread; with no `key`, the name itself is the
    subject key and the whole record is unread. Any other refused form is a plain
    PackError, because it is not a well-formed name of an unknown type.
    """
    try:
        return interfaces.canonical(platform, name)
    except UnknownInterfaceType as error:
        subject = key if key is not None else error.name
        raise UnknownInterfacePart(where, error, key=subject,
                                   fields=fields if key is not None else None,
                                   text=text if text is not None else error.name) from error
    except InterfaceNameError as error:
        raise PackError(f"{where}: {error}") from error
