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
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from ipaddress import (
    IPv4Address,
    IPv4Network,
    IPv6Network,
    ip_address,
    ip_interface,
    ip_network,
)
from typing import TypeVar

from ansible_collections.converg.verify.plugins.plugin_utils import contract as c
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
TABLE_READ = "vrf.table"
DETAIL_READ = TABLE_READ
INTERFACES_READ = "vrf.interfaces"
CONNECTED_READ = "vrf.connected"
CONNECTED6_READ = "vrf.connected6"
# The IOS address and line-protocol reads. The IPv6 id follows the `vrf.connected6`
# pattern. Both ids are provisional until the reads are registered.
IP_INTERFACE_READ = "vrf.ip_interface"
IP_INTERFACE6_READ = "vrf.ip_interface6"
# The VRF definition blocks of the configuration, projected at parse (`config_blocks`).
CONFIG_READ = "vrf.config"
# The IOS interface configuration lines that set an IPv6 address, projected at parse.
IPV6_CONFIG_READ = "vrf.ipv6_config"


@dataclass(frozen=True, kw_only=True)
class InterfaceBinding(c.Binding):
    """Address defaults declared beside the platform's interface admissions."""

    address_defaults: Mapping[str, c.DefaultFill]


class FieldFormError(ValueError):
    """A VRF field value is in a form this module does not recognise."""


class NonContiguousWildcard(FieldFormError):
    """A wildcard mask has no prefix length because its bits are not contiguous."""


def _extended_value(raw: object, what: str) -> str:
    if not isinstance(raw, str):
        raise FieldFormError(f"{what} (type {type(raw).__name__}) is not text")
    match = _IPV4.fullmatch(raw)
    if match is not None:
        try:
            address = IPv4Address(match["ip"])
        except ValueError:
            raise FieldFormError(f"{what} (type {type(raw).__name__}) has an invalid IPv4 administrator") from None
        if int(match["nn"]) > _TWO_BYTE:
            raise FieldFormError(f"{what} (type {type(raw).__name__}): an IPv4 administrator allows a 2-byte number")
        return f"{address}:{int(match['nn'])}"
    match = _ASDOT.fullmatch(raw)
    if match is not None:
        high, low = int(match["high"]), int(match["low"])
        if high > _TWO_BYTE or low > _TWO_BYTE:
            raise FieldFormError(f"{what} (type {type(raw).__name__}) has an invalid asdot AS number")
        return _as_value(high * 65536 + low, int(match["nn"]), raw, what)
    match = _ASPLAIN.fullmatch(raw)
    if match is not None:
        return _as_value(int(match["asn"]), int(match["nn"]), raw, what)
    raise FieldFormError(f"{what} (type {type(raw).__name__}) is not ASN:NN or A.B.C.D:NN")


def _as_value(asn: int, nn: int, raw: str, what: str) -> str:
    if asn > _FOUR_BYTE:
        raise FieldFormError(f"{what} (type {type(raw).__name__}) has an AS number above 4 bytes")
    if asn > _TWO_BYTE and nn > _TWO_BYTE:
        raise FieldFormError(f"{what} (type {type(raw).__name__}): a 4-byte AS number allows a 2-byte number")
    if nn > _FOUR_BYTE:
        raise FieldFormError(f"{what} (type {type(raw).__name__}) has an assigned number above 4 bytes")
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
    except ValueError:
        raise FieldFormError(f"{what} (type {type(text).__name__}) is not a network prefix") from None


def prefix(raw: object) -> str:
    """Canonical `network/length`. Host bits set are refused: that is an address.

    The length must be a decimal number; `ipaddress` would otherwise read a
    dotted mask after the slash, and read a wildcard as a host mask.
    """
    if not isinstance(raw, str) or _LENGTH.search(raw) is None:
        raise FieldFormError(f"prefix (type {type(raw).__name__}) has no decimal length")
    return str(_network(raw, "prefix"))


def host(raw: object) -> str:
    """A host address as a /32 or /128 prefix."""
    if not isinstance(raw, str):
        raise FieldFormError(f"host address (type {type(raw).__name__}) is not text")
    try:
        address = ip_address(raw)
    except ValueError:
        raise FieldFormError(f"host address (type {type(raw).__name__}) is not an IP address") from None
    return f"{address}/{address.max_prefixlen}"


def _leading_ones(value: int) -> int | None:
    """Length of a 32-bit mask made of leading ones then zeros, else None."""
    inverted = value ^ _FOUR_BYTE
    if inverted & (inverted + 1):
        return None
    return 32 - inverted.bit_length()


def _dotted_value(text: object, what: str) -> int:
    if not isinstance(text, str) or not _dotted(text):
        raise FieldFormError(f"{what} (type {type(text).__name__}) is not a dotted quad")
    return int(IPv4Address(text))


def from_mask(address: object, mask: object) -> str:
    """Prefix from an IPv4 network address and a dotted netmask (`255.255.255.0`)."""
    length = _leading_ones(_dotted_value(mask, "netmask"))
    if length is None:
        raise FieldFormError(f"netmask (type {type(mask).__name__}) is not contiguous")
    return str(_network(f"{_dotted_address(address)}/{length}", "prefix"))


def from_wildcard(address: object, wildcard: object) -> str:
    """Prefix from an address and a wildcard mask whose bits are contiguous."""
    length = _leading_ones(_dotted_value(wildcard, "wildcard") ^ _FOUR_BYTE)
    if length is None:
        raise NonContiguousWildcard(
            f"wildcard (type {type(wildcard).__name__}) is not contiguous and has no prefix length")
    return str(_network(f"{_dotted_address(address)}/{length}", "prefix"))


def _dotted_address(address: object) -> str:
    if not isinstance(address, str) or not _dotted(address):
        raise FieldFormError(f"address (type {type(address).__name__}) is not a dotted quad")
    return address


def interface_address(address: object, length: object) -> str:
    """An interface address with its length, host bits kept: `10.201.1.1/24`."""
    if not isinstance(address, str) or isinstance(length, bool) or not isinstance(length, int):
        raise FieldFormError(f"interface address (type {type(address).__name__})/(type {type(length).__name__}) is not address and length")
    try:
        value = ip_interface(f"{address}/{length}")
    except ValueError:
        raise FieldFormError(f"interface address (type {type(address).__name__})/(type {type(length).__name__}) is invalid") from None
    if str(value.ip) != address:
        raise FieldFormError(f"interface address (type {type(address).__name__}) is not in canonical form")
    return str(value)


def connected_prefix(address_with_length: object) -> str:
    """The network an interface address sits in: `10.201.1.1/24` gives `10.201.1.0/24`."""
    if not isinstance(address_with_length, str) or _LENGTH.search(address_with_length) is None:
        raise FieldFormError(f"interface address (type {type(address_with_length).__name__}) has no decimal length")
    try:
        return str(ip_interface(address_with_length).network)
    except ValueError:
        raise FieldFormError(f"interface address (type {type(address_with_length).__name__}) is invalid") from None


class SlotConflict(FieldFormError):
    """A task names two different route-maps for one route-map slot of a family."""


class ImportSlotConflict(SlotConflict):
    """A task names two different import route-maps for one address family."""


class ExportSlotConflict(SlotConflict):
    """A task names two different export route-maps for one address family."""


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
        raise FieldFormError(f"import_config (type {type(import_config).__name__}) is not a mapping")
    plain = import_config.get("map")
    unicast = (import_config.get("ipv4") or {}).get("unicast") or {}
    if not isinstance(unicast, dict):
        raise FieldFormError(f"import_config.ipv4.unicast (type {type(unicast).__name__}) is not a mapping")
    named = unicast.get("map")
    for value in (plain, named):
        if value is not None and (not isinstance(value, str) or not value):
            raise FieldFormError(f"import route-map name (type {type(value).__name__}) is not text")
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


def ipv4_unicast_export(export: object) -> dict | None:
    """Legacy single-slot canonicalizer retained for its existing callers.

    Operational evidence can contain distinct plain and family export maps.
    VrfAdapter projects those independently and does not use this helper. This
    helper's historical contract refuses different names in the two spellings.
    """
    if export is None:
        return None
    if not isinstance(export, dict):
        raise FieldFormError(f"export (type {type(export).__name__}) is not a mapping")
    plain = export.get("map")
    unicast = (export.get("ipv4") or {}).get("unicast") or {}
    if not isinstance(unicast, dict):
        raise FieldFormError(f"export.ipv4.unicast (type {type(unicast).__name__}) is not a mapping")
    named = unicast.get("map")
    for value in (plain, named):
        if value is not None and (not isinstance(value, str) or not value):
            raise FieldFormError(f"export route-map name (type {type(value).__name__}) is not text")
    if plain is not None and named is not None and plain != named:
        raise ExportSlotConflict(
            "IOS keeps one export route-map per address family; the task names "
            f"{plain} and {named}")
    name = named if named is not None else plain
    value: dict = {} if name is None else {"map": name}
    if unicast.get("prefix") is not None:
        value["limit_or_prefix"] = unicast["prefix"]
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
UNKNOWN_WORD_CLOSES = "a capture that prints the word, added to the certified vocabulary"

# The reasons a VRF part carries (contract.Unreadable.reason).
UNCERTIFIED_NAME = "uncertified_name"
UNKNOWN_WORD = "unknown_word"
UNMODELLED_KIND = "unmodelled_kind"


class UnknownInterfacePart(PackError):
    """An interface name whose type no table declares, on a subject whose key was read.

    `interface` raises it, and every VRF parser catches it where the record ends and
    returns `unreadable()` as a part of its `contract.ParseResult` (reason
    `uncertified_name`): the record's other fields are read and every other record
    of the read is kept. It stays a PackError so that a parser which does not catch
    it still refuses the whole read rather than dropping the name. It carries the
    subject `key` (the record that listed the name, or the printed name itself when
    the name is the subject key), the `fields` left unread (None for the whole
    record), the printed `word`, the exact device `text` (at most 200 characters)
    and what `closes` the gap.
    """

    reason = UNCERTIFIED_NAME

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

    def unreadable(self) -> c.Unreadable:
        """The part a parser returns in place of refusing the read."""
        return c.Unreadable(self.key, self.fields, self.reason, self.text, self.closes)


def interface(platform: str, name: object, where: str, *, key: str | None = None,
              fields: tuple[str, ...] | None = None, text: str | None = None) -> str:
    """Canonical interface name for a parser, or PackError.

    A name of an undeclared type raises `UnknownInterfacePart` naming the subject
    `key` and the `fields` it leaves unread; with no `key`, the name itself is the
    subject key and the whole record is unread. Any other refused form is a plain
    PackError, because it is not a well-formed name of an unknown type. A name with a
    space is an intake form a device never prints, so an unknown type written that way
    is refused too: it could never be a part's key.
    """
    try:
        return interfaces.canonical(platform, name)
    except UnknownInterfaceType as error:
        if not interfaces.well_formed(error.name):
            raise PackError(f"{where}: {error}") from error
        subject = key if key is not None else error.name
        raise UnknownInterfacePart(where, error, key=subject,
                                   fields=fields if key is not None else None,
                                   text=text if text is not None else error.name) from error
    except InterfaceNameError as error:
        raise PackError(f"{where}: {error}") from error


def part(key: str, fields: tuple[str, ...] | None, reason: str, text: str,
         closes: str) -> c.Unreadable:
    """One part of a VRF read: the subject key, the fields not read, why, the device
    text (at most 200 characters) and what closes the gap."""
    return c.Unreadable(key, None if fields is None else frozenset(fields), reason,
                        text[:_TEXT_LIMIT], closes)


def unknown_word(key: str, fields: tuple[str, ...], text: str,
                 closes: str = UNKNOWN_WORD_CLOSES) -> c.Unreadable:
    """A word outside a field's certified vocabulary: those fields of that record only."""
    return part(key, fields, UNKNOWN_WORD, text, closes)


def result(value: dict, parts: list[c.Unreadable]) -> dict | c.ParseResult:
    """The parser's return: the bare value when every record was read, else the value
    with its parts, each part once, in the order found."""
    return c.ParseResult(value, tuple(dict.fromkeys(parts))) if parts else value


# Key domains of the VRF reads (contract.Read.key_domain). A part's key must be in
# the domain of the read that returned it.


def prefix_key(text: object) -> bool:
    """A prefix in canonical text, as the connected reads key their routes."""
    try:
        return prefix(text) == text
    except FieldFormError:
        return False


def table_evidence(parsed, *, ios):
    """Keep the fields used by VRF categories; IOS descriptions are already digests."""
    vrfs, families = {}, {}
    for key, source in parsed['vrfs'].items():
        record = {'key': key, 'present': True, 'rd': source['rd'], 'being_deleted': source['being_deleted']}
        if 'interfaces' in source:
            record['members'] = sorted(source['interfaces'])
        if ios:
            record.update({name: source[name] for name in ('description', 'vpn_id', 'cli_format')})
        else:
            if 'state' in source:
                record['state'] = source['state']
            for afi in ('ipv4', 'ipv6'):
                if 'routing_state' in source['protocols'][afi]:
                    record[f'routing_{afi}'] = source['protocols'][afi]['routing_state']
        vrfs[key] = record
    for key, sources in parsed.get('address_families', {}).items():
        families[key] = {}
        for family, source in sources.items():
            imp = source.get('import_' + family.replace(' ', '_'))
            combined = source.get('export_' + family.replace(' ', '_'))
            plain = source.get('export_plain', combined if source.get('export_form') == 'plain' else None)
            glob = source.get('export_global', combined if source.get('export_form') == 'for_family' else None)
            record = {'key': key, 'present': True, 'active': source['active'],
                      'being_deleted': source['being_deleted'],
                      'rt_export': sorted(source['rt_export']), 'rt_import': sorted(source['rt_import']),
                      'import_map': imp['map'] if imp else None,
                      'import_limit': imp['limit_or_prefix'] if imp else None,
                      'export_map': plain['map'] if plain else None,
                      'global_export_map': glob['map'] if glob else None,
                      'export_limit': glob['limit_or_prefix'] if glob else None,
                      'import_form': source['import_form'],
                      'export_form': 'both' if plain and glob else source.get('export_form')}
            families[key][family] = record
    parts = []
    for part in getattr(parsed, 'unreadable', ()):
        if part.fields is None:
            parts.append(part)
            continue
        mapped = set()
        for field in part.fields:
            if field == 'interfaces':
                mapped.add('members')
            elif field == 'state':
                mapped.add('state')
            elif field in ('protocols.ipv4.routing_state', 'protocols.ipv6.routing_state'):
                mapped.add('routing_' + field.split('.')[1])
            # The old combined export slot remains ambiguous, but its two
            # separately captured slots above are fully read.
        if mapped:
            parts.append(c.Unreadable(part.key, frozenset(mapped), part.reason, part.text, part.closes))
    return c.ParseResult({'vrfs': vrfs, 'address_families': families}, tuple(parts))


def interface_evidence(parsed):
    """Project line protocol and addresses; configuration membership is shared."""
    records = {}
    for key, source in parsed.items():
        record = {'key': key, 'present': True}
        address = source.get('ipv4', source.get('ipv4_address'))
        record.update(ipv4=address, has_ipv4=address is not None)
        if 'ipv4_secondary' in source:
            record['ipv4_secondary'] = tuple(sorted(source['ipv4_secondary']))
        if 'protocol' in source:
            record['protocol'] = source['protocol']
            record['raw_protocol'] = source.get('raw_protocol', source['protocol'])
        records[key] = record
    parts = []
    for part in getattr(parsed, 'unreadable', ()):
        fields = None if part.fields is None else part.fields & {'protocol', 'raw_protocol', 'ipv4', 'ipv4_secondary', 'has_ipv4'}
        if fields is None or fields:
            parts.append(c.Unreadable(part.key, fields, part.reason, part.text, part.closes))
    return c.ParseResult(records, tuple(parts))


def ipv6_interface_evidence(parsed):
    """Project whether each interface holds a global IPv6 address of its own.

    The read lists only interfaces with IPv6 enabled, so an interface it omits has none.
    An unnumbered interface borrows another's address and has none of its own.
    `ipv6_addresses` holds the explicit addresses only. The device builds an address
    flagged `EUI` from a configured prefix; that prefix is in `ipv6_eui_prefixes`.
    `ipv6_link_local` is the address in use, which IOS supplies when none is configured,
    so the configured value comes from `vrf.ipv6_config` instead.
    """
    records = {}
    address_fields = frozenset({'has_ipv6', 'ipv6_addresses', 'ipv6_link_local', 'ipv6_eui_prefixes'})
    for key, source in parsed.items():
        own = source.get('ipv6', ()) if not source.get('unnumbered_from') else ()
        generated = {address for address in own if 'EUI' in source.get('ipv6_flags', {}).get(address, ())}
        eui = {str(ip_interface(address).network) for address in generated}
        records[key] = {'key': key, 'present': True, 'has_ipv6': source.get('has_ipv6') is True}
        records[key].update(ipv6_addresses=tuple(sorted(set(own) - generated)), ipv6_link_local=source.get('link_local'),
                            ipv6_eui_prefixes=tuple(sorted(eui)))
    parts = []
    for part in getattr(parsed, 'unreadable', ()):
        if part.fields is None or part.fields & {'ipv6', 'has_ipv6', 'ipv6_flags', 'link_local'}:
            fields = None if part.fields is None else (address_fields if part.fields & {'ipv6', 'has_ipv6', 'ipv6_flags'}
                                                       else frozenset({'ipv6_link_local'}))
            parts.append(c.Unreadable(part.key, fields, part.reason, part.text, part.closes))
    return c.ParseResult(records, tuple(parts))


# The vrf.config read. Configuration text never leaves these helpers and the two
# parse_config parsers: no line, line fragment or block text is stored, digested, put in
# a part, an error or a finding. A value is stored only through a grammar below, and a
# PackError or part names line and block numbers only. VRF definition blocks are numbered
# from 1 in the order printed; lines are numbered from 1 over the whole output.
CONFIG_CLOSES = "a capture that prints the line, added to the grammar"
_FOREIGN = object()
_NAME_TOKEN = re.compile(r"[^\s|\"'{}]{1,63}")
_VPN_ID = re.compile(r"[0-9A-Fa-f]{1,6}:[0-9A-Fa-f]{1,8}")
_DECIMAL = re.compile(r"0|[1-9][0-9]{0,9}")


def config_part(key: str, block: int, line: int, *, fields=None) -> c.Unreadable:
    """The part for a line of VRF `key`'s block that no grammar here places.

    It names the VRF and leaves every configuration field of the VRF and of its
    families unread; its text is fixed and carries numbers only.
    """
    return c.Unreadable(key, CONFIG_PART_FIELDS if fields is None else fields, UNMODELLED_KIND,
                        f"a VRF definition line this parser does not model, block {block} line {line}",
                        CONFIG_CLOSES)


def config_blocks(raw: object, where: str, opens: tuple[str, str], header: re.Pattern):
    """Split the output into VRF definition blocks, dropping every other block unread.

    Returns `(block, name, body)` per VRF block, body `(line, indent, text)` per
    indented line. An unindented line opens a block; one whose first two words are
    `opens` must be `header` with a VRF name, or the read is refused. `!` at the
    left margin closes the open block. An indented line with no open block refuses
    the read: the section framing differs from the one this parser models. Every
    message names numbers only.
    """
    if not isinstance(raw, str):
        raise PackError(f"{where}: line 0, block 0: the output is not text")
    blocks, seen, current, count = [], {}, None, 0
    for number, line in enumerate(raw.splitlines(), 1):
        text = line.strip()
        if not text:
            continue
        if not line[:1].isspace():
            if text == "!":
                current = None
                continue
            if tuple(text.split()[:2]) != opens:
                if text in ('Building configuration...', 'end') or re.fullmatch(r'Current configuration\s*:\s*\d+ bytes', text):
                    current = None
                    continue
                if not text.startswith(('interface ', 'router ', 'line ', 'ip route ', 'ipv6 route ',
                                        'ip routing ', 'ip access-list ', 'ipv6 access-list ')):
                    raise PackError(f"{where}: line {number} is outside any VRF definition block")
                current = _FOREIGN
                continue
            count += 1
            match = header.fullmatch(text)
            if match is None or not vrf_key(match["name"]):
                raise PackError(f"{where}: line {number} opens VRF definition block {count} "
                                "with a name this parser cannot read")
            name = match["name"]
            if name in seen:
                raise PackError(f"{where}: VRF definition block {count} repeats block {seen[name]}")
            seen[name] = count
            current = []
            blocks.append((count, name, current))
            continue
        if current is None:
            raise PackError(f"{where}: line {number} is outside any VRF definition block")
        if current is not _FOREIGN:
            current.append((number, len(line) - len(line.lstrip()), text))
    return blocks


def config_name(text: str) -> str:
    """A route-map, access-list or tag name: one token of at most 63 characters."""
    if _NAME_TOKEN.fullmatch(text) is None or not text.isprintable():
        raise FieldFormError("a name is outside its grammar")
    return text


def config_number(text: str) -> int:
    """A decimal number of at most 32 bits; the argspec gives no narrower range."""
    if _DECIMAL.fullmatch(text) is None or int(text) > _FOUR_BYTE:
        raise FieldFormError("a number is outside its grammar")
    return int(text)


def config_vpn_id(text: str) -> str:
    """A VPN id, `OUI:index` in hexadecimal, as printed."""
    if _VPN_ID.fullmatch(text) is None:
        raise FieldFormError("a VPN id is outside its grammar")
    return text


def config_ipv4(text: str) -> str:
    """An IPv4 address in canonical dotted form."""
    if not _dotted(text):
        raise FieldFormError("an address is outside its grammar")
    return text


def config_target(text: str) -> str:
    """A route target in canonical form; the refusal names no value."""
    try:
        return route_target(text)
    except FieldFormError:
        raise FieldFormError("a route target is outside its grammar") from None


def config_rd(text: str) -> str:
    """A route distinguisher in canonical form; the refusal names no value."""
    try:
        return route_distinguisher(text)
    except FieldFormError:
        raise FieldFormError("a route distinguisher is outside its grammar") from None


def description_digest(text: str) -> str:
    """The stored form of a description: a grouped SHA-256 digest, never the text."""
    from ansible_collections.converg.verify.plugins.plugin_utils.bindings.acl_fields import (
        remark_digest,
    )

    return remark_digest(text)


from typing import ClassVar

from ansible_collections.converg.verify.plugins.plugin_utils import engine
from ansible_collections.converg.verify.plugins.plugin_utils.adapting import (
    UnclaimedReasons,
    coverage_paths,
)
from ansible_collections.converg.verify.plugins.plugin_utils.categories import vrf as category
from ansible_collections.converg.verify.plugins.plugin_utils.proof import CAPTURE_PROOF_VERSION

IOS, EOS = 'cisco.ios.ios', 'arista.eos.eos'
AF_CELLS, CATEGORIES = category.AF_CELLS, category.CATEGORIES
vrf_key = category.CATEGORY.key_domain
interface_key = category.INTERFACE_CATEGORY.key_domain


def vrf_parameter(value):
    """A VRF name as one command token for the connected reads; never the `all` keyword."""
    return vrf_key(value) and c.READ_PARAMETER_TOKEN.fullmatch(value) is not None and value != 'all'


# The connected reads, projected to one shape on both platforms: the VRF the device
# printed, whether its table exists, and each route's type and canonical interface. A
# route whose interface could not be read keeps no interface; its part names the one
# vrf_interface field it can decide.
CONNECTED_FIELD = 'connected_prefix_present'
_ROUTE_TYPES = frozenset({'connected', 'local'})


def _connected_parts(parsed):
    return tuple(c.Unreadable(part.key, None if part.fields is None else frozenset({CONNECTED_FIELD}),
                              part.reason, part.text, part.closes, part.detail)
                 for part in getattr(parsed, 'unreadable', ()))


def _connected_value(vrf, table_exists, routes):
    return {'vrf': vrf, 'table_exists': table_exists,
            'routes': {prefix: {key: route[key] for key in ('type', 'interface') if key in route}
                       for prefix, route in routes.items()}}


def ios_connected_evidence(parsed):
    value = getattr(parsed, 'value', parsed)
    projected = _connected_value(value['vrf'], value['table_exists'], value['routes'])
    parts = _connected_parts(parsed)
    return c.ParseResult(projected, parts) if parts else projected


def eos_connected_evidence(parsed):
    value = getattr(parsed, 'value', parsed)
    if len(value) != 1:
        raise PackError(f'a connected read printed {len(value)} VRFs; the read names one VRF')
    (name, table), = value.items()
    projected = _connected_value(name, table['table_exists'], table['routes'])
    parts = _connected_parts(parsed)
    return c.ParseResult(projected, parts) if parts else projected


def connected_schema(version):
    """The typed evidence schema of one family's connected read."""
    def validate(value):
        if not isinstance(value, Mapping) or set(value) != {'vrf', 'table_exists', 'routes'}:
            raise ValueError('connected read value has undeclared or missing fields')
        if not vrf_key(value['vrf']) or not isinstance(value['table_exists'], bool):
            raise ValueError('connected read value has an invalid VRF or table flag')
        if not isinstance(value['routes'], Mapping) or (value['routes'] and not value['table_exists']):
            raise ValueError('connected read routes must be a mapping in an existing table')
        for prefix_text, route in value['routes'].items():
            if not prefix_key(prefix_text) or ip_network(prefix_text).version != version:
                raise ValueError('connected route prefix is not a canonical prefix of its family')
            if not isinstance(route, Mapping) or not {'type'} <= set(route) <= {'type', 'interface'}:
                raise ValueError('connected route has undeclared or missing fields')
            if route['type'] not in _ROUTE_TYPES:
                raise ValueError('connected route has an invalid type')
            if 'interface' in route and not interface_key(route['interface']):
                raise ValueError('connected route has an invalid interface')
    return validate


CONFIG_VRF_PATHS = {
    'vnet.tag': 'vnet_tag', 'ipv4.multicast.multitopology': 'ipv4_multicast_multitopology',
    'ipv6.multicast.multitopology': 'ipv6_multicast_multitopology',
}
CONFIG_AF_PATHS = {
    '.'.join(path): name for name, (path, _domain) in category.AF_CONFIG_LEAVES.items()
    if name not in {'mdt_data_ingress_replication_number', 'mdt_data_list_access_list_number',
                    'mdt_default_ingress_replication', 'mdt_mtu', 'mdt_overlay_use_bgp_spt_only'}
}
CONFIG_AF_PATHS.update({'protection.local_prefixes': 'protection_local_prefixes',
                        'route_replicate.recursion_policy.destination': 'route_replicate_recursion_policy_destination'})
CONFIG_PART_FIELDS = frozenset(category.VRF_CONFIG_NAMES | category.AF_CONFIG_NAMES)


def nested_value(value, path):
    for name in path.split('.'):
        value = value.get(name) if isinstance(value, Mapping) else None
    return value


class VrfAdapter:
    """Project only expressed operational claims; keep every written coverage leaf."""

    state_reasons: ClassVar[dict] = {state: 'This state makes no device change.' for state in ('rendered', 'parsed', 'gathered')}
    state_reasons.update({state: 'Removal and unnamed subjects need absence claims.'
                          for state in ('deleted', 'overridden', 'purged', 'absent')})

    def __init__(self, platform, module, category):
        self.platform, self.module, self.category = platform, module, category
        self.legacy = module == 'vrf'
        vendor = 'ios' if platform == IOS else 'eos'
        collection = 'cisco' if platform == IOS else 'arista'
        self.action = f'{collection}.{vendor}.{vendor}_{module}'
        self.states = frozenset({'present'} if self.legacy else {'merged', 'replaced'})
        self.argspec_module = (f'ansible_collections.{collection}.{vendor}.plugins.module_utils.network.'
                               f'{vendor}.argspec.{module}.{module}')
        self.argspec_class = module.capitalize() + 'Args'
        if self.legacy:
            self.argspec_module = __name__
            self.argspec_class = 'LegacyIosArgs' if platform == IOS else 'LegacyEosArgs'
        self.state_reasons = dict(self.state_reasons)
        if self.legacy and platform == IOS:
            self.state_reasons['present'] = ('Listed interfaces have membership claims; removal of unlisted members needs absence claims.')
        self.claimed_fields = self._claimed_fields()
        if self.module == 'vrf_interfaces':
            self.resets = frozenset({'vrf'})
        # Coverage of this action uses the verified-leaf rule: the capture declares, for each
        # written leaf, the value it feeds or why it claims nothing.
        self.proof = self.module in ('vrf', 'vrf_global', 'vrf_interfaces', 'vrf_address_family')
        if self.legacy:
            collection = 'vrfs' if platform == IOS else 'aggregate'
            self.proof_state_paths = frozenset({'state'})
            self.proof_entry_pattern = (rf'(?:task|{collection}\[(?:0|[1-9][0-9]*)\])'
                                        r'(?:\.(?:interfaces|associated_interfaces)\[(?:0|[1-9][0-9]*)\])?')
        elif self.module == 'vrf_address_family':
            self.proof_state_paths = frozenset({'state'})
            self.proof_entry_pattern = r'config\[(?:0|[1-9][0-9]*)\]\.address_families\[(?:0|[1-9][0-9]*)\]'
        elif self.module == 'vrf_interfaces':
            self.proof_feeds = {'name': 'vrf', 'vrf_name': 'vrf'}
            self.proof_state_paths = frozenset({'state'})
            self.proof_identity_feeds = frozenset()
            self.proof_entry_pattern = r'config\[(?:0|[1-9][0-9]*)\]'
        elif self.proof:
            self.proof_feeds = {'name': 'present', 'rd': 'rd', 'description': 'description_digest'}
            if platform == IOS:
                self.proof_feeds.update({'vpn.id': 'vpn_id', **CONFIG_VRF_PATHS,
                                         'route_target.exports[]': 'configured_rt_export',
                                         'route_target.imports[]': 'configured_rt_import'})
            # The role of each leaf comes from these declarations, never from a stored plan:
            # only the literal `state` path takes the state rule, and the leaf that feeds
            # presence names the subject.
            self.proof_state_paths = frozenset({'state'})
            self.proof_identity_feeds = frozenset({'present'})
            # The grammar of the original entry path capture records for each expression.
            self.proof_entry_pattern = (r'config\.vrfs' if platform == IOS else 'config') + r'\[(?:0|[1-9][0-9]*)\]'

    def _claimed_fields(self):
        if self.module == 'vrf_interfaces':
            return ('state', 'config[].name', 'config[].vrf_name')
        if self.module == 'vrf_address_family':
            prefix = 'config[].address_families[]'
            paths = ['state', 'config[].name', f'{prefix}.afi', f'{prefix}.safi']
            paths += [f'{prefix}.route_target.{key}' for key in ('export', 'import_config', 'both')]
            paths += [f'{prefix}.route_target.{key}[].rt_value' for key in ('exports', 'imports', 'both_options')]
            paths += [f'{prefix}.{way}.map' for way in ('import_config', 'export')]
            paths += [f'{prefix}.route_target.{key}[].stitching' for key in ('exports', 'imports')]
            paths += [f'{prefix}.{path}' for path in CONFIG_AF_PATHS]
            paths += [f'{prefix}.{way}.ipv4.{safi}.map' for way in ('import_config', 'export')
                      for safi in ('unicast', 'multicast')]
            paths += [f'{prefix}.export.ipv4.{safi}.prefix' for safi in ('unicast', 'multicast')]
            paths += [f'{prefix}.import_config.ipv4.unicast.limit', f'{prefix}.import_config.ipv4.multicast.prefix']
            return tuple(paths)
        if self.legacy:
            fields = ['name', 'rd', 'interfaces[]', 'associated_interfaces[]']
            if self.platform == IOS:
                fields.append('description')
            prefix = 'vrfs[]' if self.platform == IOS else 'aggregate[]'
            return ('state', *fields, *(f'{prefix}.{p}' for p in fields), f'{prefix}.state')
        prefix = 'config.vrfs[]' if self.platform == IOS else 'config[]'
        return tuple(['state', f'{prefix}.name', f'{prefix}.rd'] +
                     ([f'{prefix}.description', f'{prefix}.vpn.id', *(f'{prefix}.{path}' for path in CONFIG_VRF_PATHS),
                       f'{prefix}.route_target.exports[]', f'{prefix}.route_target.imports[]']
                      if self.platform == IOS else [f'{prefix}.description']))

    def extract(self, args, written=None):
        shape, leaves = coverage_paths(args, frozenset(), written)
        output = {'state': args.get('state', 'present' if self.legacy else 'merged'),
                  'shape': shape, 'leaf_paths': leaves, 'entries': [], 'invalid': [], 'gaps': {}}
        if args.get('purge') is True:
            output['state'] = 'absent'
        config = args.get('config')
        if self.legacy:
            config = args.get('vrfs' if self.platform == IOS else 'aggregate')
            config = [args] if config is None else config
        elif self.module == 'vrf_global' and self.platform == IOS:
            config = config.get('vrfs', []) if isinstance(config, Mapping) else []
        if not isinstance(config, (list, tuple)):
            output['invalid'].append('config')
            return output
        from ansible_collections.converg.verify.plugins.plugin_utils.bindings import vrf_fields
        used_leaves = set()
        # Proof origins: each output entry's source entry path, and each written path's value.
        proof_entries, bound, parents = [], {}, {}
        for entry_index, entry in enumerate(config):
            if not isinstance(entry, Mapping):
                output['invalid'].append('vrfs' if self.legacy else 'config')
                continue
            raw_entry = entry
            if self.legacy:
                # The legacy modules inherit common options for aggregate entries.
                entry = {key: (value if (bool(value) if self.platform == IOS else value is not None) else args.get(key))
                         for key, value in {**args, **entry}.items()}
            if self.legacy and entry.get('state', 'present') != 'present':
                output['state'] = 'absent'
            try:
                name = entry.get('name')
                if self.module == 'vrf_interfaces':
                    name = interfaces.canonical(self.platform, name)
                    target = entry.get('vrf_name')
                    if target is None and output['state'] != 'replaced':
                        for path in leaves:
                            if path == f'config[{entry_index}].name':
                                output['gaps'][path] = 'no_admission_for_leaf'
                        continue
                    target = 'default' if target is None else target
                    if not vrf_key(target):
                        raise ValueError('invalid VRF name')
                    prefix = f'config[{entry_index}]'
                    position = len(output['entries'])
                    output['entries'].append({'category': 'vrf_interface', 'key': name, 'cell': {}, 'values': {'vrf': target}})
                    proof_entries.append({'entry': prefix, 'category': 'vrf_interface', 'key': name, 'cell': {},
                                          'implicit': []})
                    for path in (prefix + '.name', prefix + '.vrf_name'):
                        if path in leaves:
                            bound[path] = (position, 'vrf', None)
                    continue
                if not vrf_key(name):
                    raise ValueError('invalid VRF name')
                if self.module == 'vrf_address_family':
                    self._families(output, entry, name, entry_index, proof_entries)
                    continue
                if self.legacy:
                    collection = 'vrfs' if self.platform == IOS else 'aggregate'
                    parent = 'task' if args.get(collection) is None else f'{collection}[{entry_index}]'
                    # Remember which common options actually supplied the aggregate entry. IOS
                    # inherits empty options too. Neither platform needs raw values here.
                    parents[parent] = {'default': name == 'default', 'inherited': [
                        field for field in ('name', 'rd', 'description', 'interfaces', 'associated_interfaces')
                        if (not raw_entry.get(field) if self.platform == IOS else raw_entry.get(field) is None)]}
                values = {'present': True}
                prefix = f'config.vrfs[{entry_index}]' if self.platform == IOS else f'config[{entry_index}]'
                here = {f'{prefix}.name': ('present', None)}
                if self.module == 'vrf_global' and self.platform == IOS:
                    values['cli_format'] = 'new'
                for field in ('rd', 'description'):
                    if entry.get(field) is not None and (field != 'description' or self.legacy and self.platform == IOS):
                        values[field] = vrf_fields.route_distinguisher(entry[field]) if field == 'rd' else description_digest(entry[field])
                        if not isinstance(values[field], str):
                            raise ValueError('invalid text')
                        here[f'{prefix}.{field}'] = (field, None)
                if self.platform == IOS and isinstance(entry.get('vpn'), Mapping) and entry['vpn'].get('id') is not None:
                    values['vpn_id'] = entry['vpn']['id']
                    here[f'{prefix}.vpn.id'] = ('vpn_id', None)
                if self.module == 'vrf_global':
                    self._global_config(output, entry, entry_index, values, here)
                if not (self.legacy and name == 'default'):
                    output['entries'].append({'category': 'vrf', 'key': name, 'cell': {}, 'values': values})
                    if self.proof:
                        position = len(output['entries']) - 1
                        proof_entries.append({'entry': parent if self.legacy else prefix, 'category': 'vrf', 'key': name, 'cell': {},
                                              'implicit': self._implicit(output['state'], values)})
                        bound.update({path: (position, *link) for path, link in here.items()})
                if self.legacy:
                    collection = 'vrfs' if self.platform == IOS else 'aggregate'
                    prefix = f'{collection}[{entry_index}].' if args.get(collection) is not None else ''

                    def source_paths(field, raw_entry=raw_entry, prefix=prefix):
                        own = raw_entry.get(field)
                        inherited = not own if self.platform == IOS else own is None
                        root = ('' if inherited else prefix) + field
                        return [path for path in leaves if path == root or path.startswith(root + '[')]

                    if name != 'default':
                        for field in ('name', *values):
                            used_leaves.update(source_paths(field))
                    for field in ('interfaces', 'associated_interfaces'):
                        paths = source_paths(field)
                        if field == 'associated_interfaces' and self.platform == IOS and (
                                not args.get('associated_interfaces') or args.get('name') != name):
                            output['gaps'].update({path: 'no_admission_for_leaf' for path in paths})
                            continue
                        used_leaves.update(paths)
                        if field == 'interfaces' and self.platform == IOS:
                            output['gaps'].update({path: 'no_reader_for_mode' for path in paths})
                        for member_index, member in enumerate(entry.get(field) or []):
                            key = interfaces.canonical(self.platform, member)
                            output['entries'].append({'category': 'vrf_interface', 'key': key, 'cell': {}, 'values': {'vrf': name}})
                            implicit = []
                            if self.platform == IOS and name == 'default' and field == 'interfaces':
                                implicit.append({'attribute': 'vrf', 'component': None,
                                                 'rule': 'listed_default_membership'})
                            proof_entries.append({'entry': f'{parent}.{field}[{member_index}]',
                                                  'category': 'vrf_interface', 'key': key, 'cell': {}, 'implicit': implicit})
            except (ValueError, TypeError, AttributeError):
                output['invalid'].append('config' if not self.legacy else 'name')
        if self.legacy:
            effective_parents = {item['entry'].partition('.')[0] for item in proof_entries}
            for path in leaves:
                if path in ('purge', 'delay') or (path.endswith('.state') and path.rsplit('.', 1)[0] not in effective_parents):
                    output['gaps'][path] = 'no_admission_for_leaf'
                normalized = re.sub(r'\[\d+\]', '[]', path)
                if normalized in self.claimed_fields and not path.endswith('state') and path not in used_leaves:
                    output['gaps'].setdefault(path, 'no_admission_for_leaf')
        if self.proof:
            output['proof'] = {'version': CAPTURE_PROOF_VERSION, 'entries': proof_entries}
            if self.legacy:
                output['proof']['parents'] = parents
            output['proof']['leaves'] = self._proof_leaves(output, leaves, bound)
        return output

    @staticmethod
    def _implicit(state, values):
        """Values of an entry that no written leaf carries, each with the rule that adds it."""
        found = ([{'attribute': 'cli_format', 'component': None, 'rule': 'vrf_definition_form'}]
                 if 'cli_format' in values else [])
        if state == 'replaced':
            found += [{'attribute': name, 'component': None, 'rule': 'replaced_resets_unnamed'}
                      for name in ('rd', 'description_digest') if name in values and values[name] is None]
            found += [{'attribute': name, 'component': {'exact': True}, 'rule': 'replaced_assigns_set'}
                      for name in category.CONFIG_SETS if name in values]
        return found

    def _proof_leaves(self, output, leaves, bound):
        """One record per written leaf: the value it feeds, or the rule under which it claims nothing.

        A leaf with neither is left out, and the planner refuses the task for it.
        """
        records = []
        for path in leaves:
            if path in self.proof_state_paths:
                records.append({'path': path, 'role': 'state'})
                continue
            reason = output['gaps'].get(path)
            if reason is None and re.sub(r'\[\d+\]', '[]', path) not in self.claimed_fields:
                reason = 'no_reader_for_leaf' if self.legacy or self.module == 'vrf_interfaces' else 'no_admission_for_leaf'
            if self.module == 'vrf_address_family':
                if reason is not None:
                    rule = 'family_uncertified_option' if reason == 'uncertified_read' else 'family_unused_option'
                    records.append({'path': path, 'no_claim': reason, 'rule': rule})
                else:
                    records.append({'path': path, 'role': self.proof_source_role(path)})
                continue
            if self.legacy:
                if reason is not None:
                    rule = {'no_reader_for_mode': 'legacy_interface_mode', 'no_reader_for_leaf': 'unread_leaf',
                            'no_admission_for_leaf': 'legacy_unused_option'}[reason]
                    records.append({'path': path, 'no_claim': reason, 'rule': rule})
                else:
                    records.append({'path': path, 'role': self.proof_source_role(path)})
                continue
            if reason is not None:
                rule = {'no_admission_for_leaf': 'unadmitted_leaf', 'uncertified_read': 'uncertified_form'}.get(reason)
                if reason == 'no_reader_for_leaf':
                    rule = 'unread_leaf'
                elif self.module == 'vrf_interfaces' and re.fullmatch(r'config\[\d+\]\.name', path):
                    rule = 'missing_vrf_target'
                if rule is not None:
                    records.append({'path': path, 'no_claim': reason, 'rule': rule})
                continue
            link = bound.get(path)
            if link is None or link[1] not in output['entries'][link[0]]['values']:
                continue
            position, attribute, component = link
            records.append({'path': path, 'entry': position,
                            'role': 'identity' if attribute in self.proof_identity_feeds else 'value',
                            'attribute': attribute, 'component': component})
        return records

    def proof_source_role(self, path):
        if self.module == 'vrf_address_family':
            return 'sources' if path != 'state' and re.sub(r'\[\d+\]', '[]', path) in self.claimed_fields else None
        if not self.legacy:
            return None
        generic = re.sub(r'\[\d+\]', '[]', path)
        if generic not in self.claimed_fields or path == 'state':
            return None
        return 'entry_state' if path.endswith('.state') else 'sources'

    def proof_source_links(self, path, fields):
        """Find every normalized VRF or membership value supplied by a legacy option."""
        if self.module == 'vrf_address_family':
            return self._family_links(path, fields)
        links = []
        source_values = set()
        metadata = fields['proof']
        for decl, data in zip(metadata['entries'], fields['entries'], strict=True):
            location = decl['entry']
            parent, _separator, member = location.partition('.')
            inherited = metadata['parents'][parent]['inherited']

            def written(field, parent=parent, inherited=inherited):
                first = field.split('[', 1)[0]
                return field if parent == 'task' or first in inherited else f'{parent}.{field}'

            if path == parent + '.state':
                links.append((location, None, None))
            elif data['category'] == 'vrf':
                for attribute in data['values']:
                    field = 'name' if attribute == 'present' else attribute
                    if written(field) == path:
                        links.append((location, attribute, None))
                        source_values.add(data['key'] if field == 'name' else data['values'][attribute])
            elif ((path == written('name') and not metadata['parents'][parent]['default'])
                  or (path == written(member) and not (self.platform == IOS and member.startswith('interfaces[')))):
                links.append((location, 'vrf', None))
                source_values.add(data['values']['vrf'] if path == written('name') else data['key'])
        if len(source_values) > 1:
            raise ValueError('one written VRF input supplies different values to its entries')
        return links

    @staticmethod
    def _family_links(path, fields):
        links = []
        for decl, entry in zip(fields['proof']['entries'], fields['entries'], strict=True):
            location = decl['entry']
            if path == location.split('.address_families[', 1)[0] + '.name':
                links.append((location, 'active', None))
                continue
            if not path.startswith(location + '.'):
                continue
            relative = path[len(location) + 1:]
            if relative in ('afi', 'safi'):
                links.append((location, 'active', None))
            elif relative in CONFIG_AF_PATHS:
                field = CONFIG_AF_PATHS[relative]
                if field in entry['values']:
                    links.append((location, field, None))
            elif relative == 'export.map':
                links.append((location, 'export_map', None))
            elif relative == 'import_config.map':
                links.extend((location, attr, None) for attr in ('import_map', 'import_form'))
            else:
                source = relative.removesuffix('.rt_value').removesuffix('.stitching')
                target = decl['targets'].get(source)
                if target is not None and 'member' in target:
                    attribute = VrfAdapter._target_attribute(source, target)
                    links.append((location, attribute, {'member': target['member']}))
        return links

    @staticmethod
    def _target_attribute(source, target):
        key = source.removeprefix('route_target.')
        grouped = re.fullmatch(r'(exports|imports)\[\d+\]', key)
        direction = {'export': 'export', 'import_config': 'import', 'exports': 'export', 'imports': 'import'}.get(
            grouped[1] if grouped else key)
        if direction is None:
            raise ValueError('unknown address-family route target path')
        base = 'configured_rt_' + direction
        allowed = (base, base + '_stitching') if grouped else (base,)
        if target['attribute'] not in allowed:
            raise ValueError('the written route target and its contribution disagree on direction or form')
        return target['attribute']

    def proof_implicit_holds(self, rule, record, expression):
        if rule != 'listed_default_membership' or not self.legacy or self.platform != IOS:
            return False
        return (expression['category'] == 'vrf_interface' and expression['state'] == 'merged'
                and re.fullmatch(r'(?:task|vrfs\[\d+\])\.interfaces\[\d+\]', expression['entry'] or '') is not None
                and record['attribute'] == 'vrf' and record['value'] == 'default' and record['component'] is None)

    def proof_no_claim_holds(self, rule, path, context=None):
        """Check why this input has no admitted device check."""
        generic = re.sub(r'\[\d+\]', '[]', path)
        if self.module == 'vrf_address_family':
            if context is None or context.fields is None:
                return False
            match = re.fullmatch(r'(config\[\d+\]\.address_families\[\d+\])\.(.+)', path)
            field = None
            if match:
                location, relative = match.groups()
                field = CONFIG_AF_PATHS.get(relative)
                if relative.startswith('route_target.'):
                    source = relative.removesuffix('.rt_value').removesuffix('.stitching')
                    field = next((self._target_attribute(source, e['targets'][source]) for e in context.fields['proof']['entries']
                                  if e['entry'] == location and source in e['targets']), None)
            uncertified = field is not None and 'vrf_af.' + field not in self._certified_forms()
            if rule == 'family_uncertified_option':
                return uncertified and not self._family_links(path, context.fields)
            if rule == 'family_unused_option':
                return path != 'state' and not uncertified and not self._family_links(path, context.fields)
            return False
        if self.legacy:
            if path in ('purge', 'delay'):
                return rule == 'legacy_unused_option'
            if rule == 'unread_leaf':
                return generic not in self.claimed_fields
            if context is None or context.fields is None or self.proof_source_role(path) is None:
                return False
            if rule == 'legacy_interface_mode':
                return self.platform == IOS and generic.split('.')[-1] == 'interfaces[]'
            if rule == 'legacy_unused_option':
                return not self.proof_source_links(path, context.fields)
            return False
        if self.module == 'vrf_interfaces':
            if rule == 'missing_vrf_target' and context is not None and generic == 'config[].name':
                entry = path.removesuffix('.name')
                return entry not in context.entries and entry + '.vrf_name' not in context.leaves
            return rule == 'unread_leaf' and generic not in self.claimed_fields
        if rule == 'unadmitted_leaf':
            return generic not in self.claimed_fields
        if rule == 'uncertified_form':
            match = re.fullmatch(self.proof_entry_pattern + r'\.(.+)', path)
            relative = re.sub(r'\[\d+\]', '[]', match[1]) if match else None
            field = self.proof_feeds.get(relative) if self.proof else None
            # Only the leaves _config_value admits pass the certified-form gate; rd and
            # vpn.id are admitted through the table read, so this rule never covers them.
            gated = {'description_digest', 'configured_rt_export', 'configured_rt_import', *CONFIG_VRF_PATHS.values()}
            return field in gated and 'vrf.' + field not in self._certified_forms()
        return False

    def _families(self, output, entry, name, entry_index, proof_entries):
        if not entry.get('address_families'):
            output['gaps'][f'config[{entry_index}].name'] = 'no_admission_for_leaf'
        for family_index, family in enumerate(entry.get('address_families') or []):
            prefix = f'config[{entry_index}].address_families[{family_index}]'
            afi, safi = family.get('afi'), family.get('safi', 'unicast')
            cell = {'afi': afi, 'safi': safi}
            if c.Cell.from_dict(cell) not in AF_CELLS:
                raise ValueError('invalid address family')
            values = {'active': True}
            targets = self._family_config(output, family, prefix, values)
            imp = family.get('import_config') or {}
            nested = {}
            plain, named = imp.get('map'), nested.get('map')
            if plain is not None and named is not None and plain != named:
                raise ValueError('conflicting import slot')
            if plain is not None or named is not None:
                values['import_map'] = named if named is not None else plain
                values['import_form'] = 'for_family' if named is not None else 'plain'
            for leaf in ('limit', 'prefix'):
                if nested.get(leaf) is not None:
                    values['import_limit'] = nested[leaf]
            exp = family.get('export') or {}
            if exp.get('map') is not None:
                values['export_map'] = exp['map']
            nested = {}
            if nested.get('map') is not None:
                values['global_export_map'] = nested['map']
            if nested.get('prefix') is not None:
                values['export_limit'] = nested['prefix']
            for path in output['leaf_paths']:
                for way in ('import_config', 'export'):
                    root = f'{prefix}.{way}.'
                    if path.startswith(root) and '.ipv4.' in path and not path.startswith(f'{root}{afi}.{safi}.'):
                        output['gaps'][path] = 'no_admission_for_leaf'
            output['entries'].append({'category': 'vrf_af', 'key': name, 'cell': cell, 'values': values})
            implicit = []
            if 'configured_rt_comparison' in values:
                mode, = values['configured_rt_comparison']
                implicit.append({'attribute': 'configured_rt_comparison', 'component': {'member': mode},
                                 'rule': 'family_target_comparison'})
                if output['state'] == 'replaced':
                    implicit.append({'attribute': 'configured_rt_comparison', 'component': {'exact': True},
                                     'rule': 'family_target_comparison'})
            if output['state'] == 'replaced':
                implicit.extend({'attribute': attr, 'component': {'exact': True}, 'rule': 'replaced_assigns_set'}
                                for attr in category.CONFIG_SETS if attr in values)
            proof_entries.append({'entry': prefix, 'key': name, 'cell': cell, 'category': 'vrf_af',
                                  'implicit': implicit, 'targets': targets})

    def _certified_forms(self):
        from ansible_collections.converg.verify.plugins.plugin_utils.bindings import (
            eos_vrf,
            ios_vrf,
        )
        return (ios_vrf if self.platform == IOS else eos_vrf).CERTIFIED_FORMS

    def _config_value(self, output, prefix, field, value, values, paths):
        form = ('vrf_af.' if self.module == 'vrf_address_family' else 'vrf.') + field
        if form in self._certified_forms():
            values[field] = value
        else:
            for path in output['leaf_paths']:
                if any(path == prefix + '.' + leaf or path.startswith(prefix + '.' + leaf + '[') for leaf in paths):
                    output['gaps'][path] = 'uncertified_read'

    def _global_config(self, output, entry, index, values, here=None):
        here = {} if here is None else here
        prefix = f'config.vrfs[{index}]' if self.platform == IOS else f'config[{index}]'
        if entry.get('description') is not None:
            here[f'{prefix}.description'] = ('description_digest', None)
            self._config_value(output, prefix, 'description_digest', description_digest(entry['description']), values, ['description'])
        elif output['state'] == 'replaced':
            self._config_value(output, prefix, 'description_digest', None, values, [])
        if output['state'] == 'replaced':
            values.setdefault('rd', None)
        if self.platform != IOS:
            return
        for path, field in CONFIG_VRF_PATHS.items():
            value = nested_value(entry, path)
            if value is not None:
                here[f'{prefix}.{path}'] = (field, None)
                self._config_value(output, prefix, field, value, values, [path])
        targets = entry.get('route_target') or {}
        for direction, key in (('export', 'exports'), ('import', 'imports')):
            raw = targets.get(key)
            if raw is not None or output['state'] == 'replaced':
                # Each written path binds to its own value, before the set is sorted and de-duplicated.
                for position, value in enumerate(raw or ()):
                    here[f'{prefix}.route_target.{key}[{position}]'] = (
                        'configured_rt_' + direction, {'member': route_target(value)})
                found = sorted({route_target(value) for value in raw or ()})
                self._config_value(output, prefix, 'configured_rt_' + direction, found, values, ['route_target.' + key])

    def _family_config(self, output, family, prefix, values):
        for path, field in CONFIG_AF_PATHS.items():
            value = nested_value(family, path)
            if value is not None:
                self._config_value(output, prefix, field, value, values, [path])
        targets = family.get('route_target') or {}
        ordinary, ordinary_paths, stitched_directions = {}, {}, set()
        locations = {}
        triggered = False
        for direction, names in (('export', ('export', 'exports')), ('import', ('import_config', 'imports'))):
            found, stitched = [], []
            paths, stitch_paths = [], []
            if targets.get(names[1]) is not None and targets.get(names[0]) is not None:
                output['gaps'][prefix + '.route_target.' + names[0]] = 'no_admission_for_leaf'
            for key in names[1:] if targets.get(names[1]) is not None else names[:1]:
                raw = targets.get(key)
                if raw is None:
                    continue
                if raw == []:
                    triggered = True
                for index, item in enumerate(raw if isinstance(raw, list) else [raw]):
                    path = 'route_target.' + key + (f'[{index}]' if isinstance(raw, list) and isinstance(item, Mapping) else '')
                    if isinstance(item, Mapping):
                        if item.get('rt_value') is None:
                            for leaf in output['leaf_paths']:
                                if leaf.startswith(prefix + '.' + path + '.'):
                                    output['gaps'][leaf] = 'no_admission_for_leaf'
                            continue
                        triggered = True
                        locations[path] = (direction, item.get('stitching') is True, route_target(item['rt_value']))
                        if item.get('stitching') is True:
                            stitched.append(route_target(item['rt_value']))
                            stitch_paths.extend([path + '.rt_value', path + '.stitching'])
                            continue
                        paths.extend([path + '.rt_value', path + '.stitching'])
                        item = item['rt_value']
                    else:
                        triggered = True
                        paths.append(path)
                        locations[path] = (direction, False, route_target(item))
                    found.append(route_target(item))
            ordinary_paths[direction] = paths
            if found:
                ordinary[direction] = sorted(set(found))
            if stitched:
                stitched_directions.add(direction)
                self._config_value(output, prefix, 'configured_rt_' + direction + '_stitching',
                                   sorted(set(stitched)), values, stitch_paths)
        if triggered and output['state'] == 'replaced':
            for direction in {'export', 'import'} - stitched_directions:
                self._config_value(output, prefix, 'configured_rt_' + direction + '_stitching', [], values, [])
        # An omitted or empty route_target mapping does not clear either direction.
        if ordinary or triggered and output['state'] == 'replaced':
            for direction in ('export', 'import'):
                if direction in ordinary or output['state'] == 'replaced':
                    if output['state'] == 'replaced':
                        self._config_value(output, prefix, 'configured_rt_' + direction, ordinary.get(direction, []),
                                           values, ordinary_paths[direction])
                    else:
                        values['configured_rt_' + direction] = ordinary[direction]
            values['configured_rt_comparison'] = ['exact' if output['state'] == 'replaced' else 'contains']
        # Unsupported leaves stay unclaimed even when other fields in this family render.
        for path in output['leaf_paths']:
            if path.startswith(prefix + '.'):
                relative = re.sub(r'\[\d+\]', '[]', path[len(prefix) + 1:])
                supported = {*CONFIG_AF_PATHS, 'afi', 'safi', 'export.map', 'import_config.map',
                             'route_target.export', 'route_target.import_config',
                             'route_target.exports[].rt_value', 'route_target.exports[].stitching',
                             'route_target.imports[].rt_value', 'route_target.imports[].stitching'}
                if relative not in supported:
                    output['gaps'][path] = 'no_admission_for_leaf'

        # Keep only canonical values admitted by the extractor, with their original list positions.
        captured = {}
        for path, (direction, stitching, value) in locations.items():
            attribute = 'configured_rt_' + direction + ('_stitching' if stitching else '')
            captured[path] = {'attribute': attribute}
            if value in values.get(attribute, ()):
                captured[path]['member'] = value
        return captured

    def invalid_fields(self, fields):
        return tuple(fields.get('invalid', ())) + tuple(fields.get('alias_conflicts', ()))

    def supports(self, fields):
        return fields.get('state') in self.states and not self.invalid_fields(fields)

    def subject_keys(self, device, fields):
        return tuple(c.SubjectKey(device, c.Cell.from_dict(e['cell']), e['key'])
                     for e in fields.get('entries', ()))

    def to_assertions(self, device, fields, binding):
        from ansible_collections.converg.verify.plugins.plugin_utils import bindings
        state = 'merged' if fields['state'] == 'present' else fields['state']
        resets = self.resets if self.module == 'vrf_interfaces' else None if self.legacy else frozenset()
        if self.module == 'vrf_global' and self.platform == IOS:
            resets = frozenset({'description', 'vpn_id'})
            resets |= frozenset(field for field in CONFIG_VRF_PATHS.values() if 'vrf.' + field in self._certified_forms())
        if self.module == 'vrf_address_family':
            # Replacement removes plain maps, even when it leaves route targets alone.
            # Their operational slots can also hold nested forms, so no empty default is claimed.
            resets = frozenset({'import_map', 'export_map', 'import_form'})
            resets |= frozenset(field for field in CONFIG_AF_PATHS.values() if 'vrf_af.' + field in self._certified_forms())
        return [engine.assert_named(CATEGORIES[e['category']], bindings.get(e['category'], self.platform),
                                    c.SubjectKey(device, c.Cell.from_dict(e['cell']), e['key']), e['values'], state,
                                    resets=resets)
                for e in fields['entries']]

    def unclaimed_reasons(self, fields):
        reason = 'no_admission_for_leaf' if self.module in ('vrf_global', 'vrf_address_family') else 'no_reader_for_leaf'
        gaps = {path: reason for path in fields.get('leaf_paths', ())
                if re.sub(r'\[\d+\]', '[]', path) not in self.claimed_fields and path not in ('state', 'purge', 'delay')}
        gaps.update(fields.get('gaps', {}))
        return UnclaimedReasons(None, gaps)


def _l3_address(raw, version):
    if not isinstance(raw, str) or _LENGTH.search(raw) is None or '%' in raw:
        raise FieldFormError('an interface address needs an address and decimal length')
    try:
        parsed = ip_interface(raw)
    except ValueError:
        raise FieldFormError('an interface address is outside its grammar') from None
    if parsed.version != version:
        raise FieldFormError('an interface address has the wrong family')
    return str(parsed)


def l3_ipv4_address(raw):
    """Canonical IPv4 interface address from a decimal length or a dotted netmask."""
    if isinstance(raw, str) and ' ' in raw:
        pieces = raw.split(' ')
        if len(pieces) != 2:
            raise FieldFormError('an IPv4 address needs one space before its netmask')
        address, mask = pieces
        try:
            length = _leading_ones(_dotted_value(mask, 'netmask'))
        except FieldFormError:
            raise FieldFormError('an IPv4 netmask is outside its grammar') from None
        if length is None:
            raise FieldFormError('an IPv4 netmask is not contiguous')
        return _l3_address(f'{address}/{length}', 4)
    return _l3_address(raw, 4)


def l3_ipv6_address(raw):
    return _l3_address(raw, 6)


def l3_ipv6_link_local(raw):
    if not isinstance(raw, str) or '%' in raw:
        raise FieldFormError('a link-local address is outside its grammar')
    try:
        value = ip_interface(l3_ipv6_address(raw)).ip if '/' in raw else ip_address(raw)
    except ValueError:
        raise FieldFormError('a link-local address is outside its grammar') from None
    if value.version != 6:
        raise FieldFormError('a link-local address has the wrong family')
    return str(value)


def l3_eui_prefix(raw):
    return str(ip_interface(l3_ipv6_address(raw)).network)


# The selectors each address family writes beside an address, and the address forms each
# L3 no-claim rule covers. An item converg reads binds its address and every written
# selector to the one slot `_address` chooses.
L3_SELECTORS = {'ipv4': ('secondary',), 'ipv6': ('eui', 'link_local')}
L3_FORM_RULES = {'unadmitted_address_form': frozenset({'dhcp'}),
                 'unread_address_form': frozenset({'cga', 'segment_routing', 'virtual', 'eos_ipv6'})}
_L3_ITEM = re.compile(r'(config\[\d+\]\.(ipv4|ipv6)\[\d+\])\.(address|secondary|eui|link_local)')


class L3Adapter(VrfAdapter):
    """Claim canonical address slots from the L3 resource modules.

    Replacement defaults still need live confirmation on both platforms. Published
    samples certify secondary and IOS IPv6 forms; EOS IPv6 has no read yet.
    """

    unclaimed_read = 'platform.interfaces'

    def __init__(self, platform, category):
        super().__init__(platform, 'l3_interfaces', category)
        self.resets = frozenset(category_address_names(platform))
        self.proof = True
        ipv4 = frozenset({'ipv4', 'ipv4_secondary'})
        self.proof_feeds = {'ipv4[].address': ipv4, 'ipv4[].secondary': ipv4}
        if platform == IOS:
            ipv6 = frozenset({'ipv6_addresses', 'ipv6_link_local', 'ipv6_eui_prefixes'})
            self.proof_feeds.update({'ipv6[].address': ipv6, 'ipv6[].eui': ipv6,
                                     'ipv6[].link_local': frozenset({'ipv6_addresses', 'ipv6_link_local'})})
        self.proof_state_paths = frozenset({'state'})
        self.proof_identity_feeds = frozenset()
        self.proof_entry_paths = frozenset({'name'})
        self.proof_entry_pattern = r'config\[(?:0|[1-9][0-9]*)\]'

    def _claimed_fields(self):
        fields = ('state', 'config[].name', 'config[].ipv4[].address', 'config[].ipv4[].secondary')
        if self.platform == IOS:
            fields += ('config[].ipv6[].address', 'config[].ipv6[].eui', 'config[].ipv6[].link_local')
        return fields

    def extract(self, args, written=None):
        shape, leaves = coverage_paths(args, frozenset(), written)
        state = args.get('state', 'merged')
        valid_state = isinstance(state, str) and state in self.states | self.state_reasons.keys()
        output = {'state': state if valid_state else None, 'shape': shape, 'leaf_paths': leaves,
                  'entries': [], 'invalid': [] if valid_state else ['state'], 'gaps': {}}
        config = args.get('config', [])
        if not isinstance(config, (list, tuple)):
            output['invalid'].append('config')
            return output
        # Proof origins: each output entry's written entry, the slot of each written address
        # and selector path, the form of each item converg does not read, and the rule of
        # each declared no-claim, and the entries with no address. Nothing is recovered from
        # the sorted values later.
        entry_records, positions, bound, forms, rules, empty = [], {}, {}, {}, {}, []
        supported = output['state'] in self.states
        for index, entry in enumerate(config):
            root = f'config[{index}]'
            if not isinstance(entry, Mapping):
                output['invalid'].append(root)
                continue
            try:
                name = interfaces.canonical(self.platform, entry.get('name'))
            except (ValueError, TypeError):
                output['invalid'].append(root + '.name')
                continue
            values = {}
            position = len(output['entries'])
            for family in ('ipv4', 'ipv6'):
                listed = entry.get(family) or []
                if not isinstance(listed, (list, tuple)):
                    output['invalid'].append(root + '.' + family)
                    continue
                for number, item in enumerate(listed):
                    path = f'{root}.{family}[{number}]'
                    if not isinstance(item, Mapping):
                        output['invalid'].append(path)
                        continue
                    if item.get('address') is None:
                        for selector in ('secondary', 'eui', 'link_local'):
                            if path + '.' + selector in leaves:
                                output['gaps'][path + '.' + selector] = 'no_admission_for_leaf'
                                rules[path + '.' + selector] = 'selector_without_address'
                        continue
                    gap = self._address_gap(family, item)
                    if gap:
                        for leaf in leaves:
                            if leaf.startswith(path + '.'):
                                selected = leaf.endswith(('.address', '.secondary', '.eui', '.link_local'))
                                output['gaps'][leaf] = gap if selected else 'no_reader_for_leaf'
                                if selected and self.proof:
                                    forms[leaf] = self._address_form(family, item, gap)
                        continue
                    try:
                        attribute, value = self._address(family, item)
                        if attribute in category.ADDRESS_SETS:
                            values[attribute] = sorted(set(values.get(attribute, ())) | {value})
                        elif attribute in values:
                            raise FieldFormError('more than one address names a scalar slot')
                        else:
                            values[attribute] = value
                    except (FieldFormError, TypeError):
                        output['invalid'].append(path + '.address')
                        continue
                    # The address and each written selector feed the slot chosen here.
                    component = {'member': value} if attribute in category.ADDRESS_SETS else None
                    for key in ('address', *L3_SELECTORS[family]):
                        leaf = f'{path}.{key}'
                        if leaf not in leaves:
                            continue
                        if key == 'link_local' and item.get('eui') is True:
                            # EUI takes priority, so this selector chose nothing. A task in a
                            # state converg does not admit keeps its state reason here.
                            if supported:
                                output['gaps'][leaf] = 'no_admission_for_leaf'
                                rules[leaf] = 'selector_ignored'
                            continue
                        bound[leaf] = (position, attribute, component)
            output['entries'].append({'category': 'vrf_interface', 'key': name, 'cell': {}, 'values': values})
            positions[index] = position
            entry_records.append({'entry': root, 'category': 'vrf_interface', 'key': name, 'cell': {},
                                  'implicit': [{'attribute': attribute, 'component': {'exact': True},
                                                'rule': 'replaced_assigns_set'}
                                               for attribute in category.ADDRESS_SETS
                                               if attribute in values and output['state'] == 'replaced']})
            if not values:
                empty.append(root)
        # A merged entry with no address makes no claim of its own, nor does a merged task
        # whose entries have none. A refused task keeps its refusal reason on every leaf.
        if output['state'] == 'merged' and not output['invalid']:
            for root in empty:
                if root + '.name' in leaves:
                    output['gaps'][root + '.name'] = 'no_subject_in_scope'
                    rules[root + '.name'] = 'entry_without_effect'
            if 'state' in leaves and output['entries'] and not any(item['values'] for item in output['entries']):
                output['gaps']['state'] = 'no_subject_in_scope'
                rules['state'] = 'task_without_effect'
        if self.proof:
            output['proof'] = {'version': CAPTURE_PROOF_VERSION, 'entries': entry_records,
                               'leaves': self._l3_proof_leaves(output, leaves, positions, bound, forms, rules)}
        return output

    def _l3_proof_leaves(self, output, leaves, positions, bound, forms, rules):
        """One record per written leaf: the slot or entry it feeds, or the rule under which it claims nothing.

        A leaf with neither is left out, and the planner refuses the task for it.
        """
        records = []
        for path in leaves:
            reason = output['gaps'].get(path)
            if path in self.proof_state_paths and reason is None:
                records.append({'path': path, 'role': 'state'})
                continue
            generic = re.sub(r'\[\d+\]', '[]', path)
            if reason is None and generic not in self.claimed_fields:
                reason = 'no_reader_for_leaf'
            if reason is not None:
                rule = rules.get(path)
                if rule is None and generic not in self.claimed_fields and reason == 'no_reader_for_leaf':
                    rule = 'unread_leaf'
                if rule is None and path in forms:
                    rule = next((name for name, found in L3_FORM_RULES.items() if forms[path] in found), None)
                if rule is not None:
                    record = {'path': path, 'no_claim': reason, 'rule': rule}
                    if path in forms:
                        record['form'] = forms[path]
                    records.append(record)
                continue
            named = re.fullmatch(r'config\[(\d+)\]\.name', path)
            if named is not None and int(named[1]) in positions:
                records.append({'path': path, 'entry': positions[int(named[1])], 'role': 'entry'})
                continue
            if path in bound:
                position, attribute, component = bound[path]
                records.append({'path': path, 'entry': position, 'role': 'value', 'attribute': attribute,
                                'component': component})
        return records

    def proof_leaf_problems(self, leaves):
        """An address and its written selectors must bind to one slot of their own entry."""
        slots = {}
        for leaf in leaves:
            if not isinstance(leaf, Mapping) or 'attribute' not in leaf or not isinstance(leaf.get('path'), str):
                continue
            item = _L3_ITEM.fullmatch(leaf['path'])
            if item is not None:
                slots.setdefault(item[1], set()).add(repr((leaf.get('entry'), leaf.get('attribute'),
                                                           sorted((leaf.get('component') or {}).items()))))
        return [f'the leaves of item {item} bind to more than one value' for item, found in sorted(slots.items())
                if len(found) > 1]

    def proof_no_claim_holds(self, rule, path, context=None):
        """Check a declared no-claim rule by its predicate for this written path and its context."""
        generic = re.sub(r'\[\d+\]', '[]', path)
        if rule == 'unread_leaf':
            return generic not in self.claimed_fields
        if not self.proof or context is None:
            return False
        if rule == 'task_without_effect':
            return path == 'state' and bool(context.entries) and not any(context.entries.values())
        if rule == 'entry_without_effect':
            named = re.fullmatch(r'(config\[\d+\])\.name', path)
            return named is not None and context.entries.get(named[1]) == []
        item = _L3_ITEM.fullmatch(path)
        if item is None:
            return False
        prefix, family, key = item.groups()
        if rule == 'selector_without_address':
            return key in L3_SELECTORS[family] and f'{prefix}.address' not in context.leaves
        if rule == 'selector_ignored':
            chosen = (context.leaves.get(f'{prefix}.eui') or {}).get('requirement') or {}
            demands = chosen.get('demands') or []
            return (family, key) == ('ipv6', 'link_local') and bool(demands) and all(
                (context.contributions.get(cid) or {}).get('attribute') == 'ipv6_eui_prefixes' for cid in demands)
        if rule in L3_FORM_RULES:
            # The capture names the form; no leaf of the item may carry a requirement.
            form = (context.declared or {}).get('form')
            supported_forms = ({'dhcp', 'virtual', 'eos_ipv6'} if self.platform == EOS
                               else {'dhcp', 'cga', 'segment_routing'})
            form_family = 'ipv4' if form in ('dhcp', 'virtual') else 'ipv6'
            return (form in L3_FORM_RULES[rule] and form in supported_forms and family == form_family
                    and not any('requirement' in leaf for name, leaf in context.leaves.items()
                                if name.startswith(prefix + '.')))
        return False

    def _address_gap(self, family, item):
        if family == 'ipv4':
            if (isinstance(item['address'], str) and item['address'].lower() == 'dhcp'
                    or any(item.get(key) is not None for key in ('dhcp', 'dhcp_client', 'dhcp_hostname', 'pool'))):
                return 'no_admission_for_leaf'
            if self.platform == EOS and item.get('virtual') is True:
                return 'no_reader_for_leaf'
        elif self.platform == EOS or item.get('cga') is True or any((item.get('segment_routing') or {}).values()):
            return 'no_reader_for_leaf'
        return None

    def _address_form(self, family, item, gap):
        """Return the form that caused the reader or admission gap."""
        if family == 'ipv4':
            return 'dhcp' if gap == 'no_admission_for_leaf' else 'virtual'
        if self.platform == EOS:
            return 'eos_ipv6'
        return 'cga' if item.get('cga') is True else 'segment_routing'

    @staticmethod
    def _address(family, item):
        if family == 'ipv4':
            return ('ipv4_secondary' if item.get('secondary') is True else 'ipv4', l3_ipv4_address(item['address']))
        if item.get('eui') is True:
            return 'ipv6_eui_prefixes', l3_eui_prefix(item['address'])
        if item.get('link_local') is True:
            return 'ipv6_link_local', l3_ipv6_link_local(item['address'])
        return 'ipv6_addresses', l3_ipv6_address(item['address'])

    def to_assertions(self, device, fields, binding):
        return [engine.assert_named(self.category, binding, c.SubjectKey(device, c.Cell(), entry['key']),
                                    entry['values'], fields['state'], resets=self.resets) for entry in fields['entries']]

    def withhold_invalid(self, fields):
        """Return fields unchanged because extract stores only canonical address values.

        Rebuilt arguments can contain unmasked text. An invalid value is dropped and
        only its option path enters invalid. Shape and leaf_paths hold paths only, and
        the proof metadata holds paths, canonical addresses and form codes;
        running_config is never copied. Storing any raw value breaks this rule and
        requires withholding it here.
        """
        return fields


def category_address_names(platform):
    return category.ADDRESS_ATTRIBUTES if platform == IOS else ('ipv4', 'ipv4_secondary')


class LegacyIosArgs:
    """Public legacy argument shape for callback reconstruction without executing main."""
    argument_spec: ClassVar[dict] = {
        'vrfs': {'type': 'list', 'elements': 'raw'},
        **{name: {'type': 'str'} for name in ('name', 'rd', 'description')},
        **{name: {'type': 'list', 'elements': 'str'} for name in
           ('interfaces', 'associated_interfaces', 'route_export', 'route_import', 'route_both',
            'route_export_ipv4', 'route_import_ipv4', 'route_both_ipv4',
            'route_export_ipv6', 'route_import_ipv6', 'route_both_ipv6')},
        'address_family': {'type': 'list', 'elements': 'dict', 'options': {
            'afi': {'type': 'str', 'choices': ['ipv4', 'ipv6']},
            'mdt': {'type': 'dict', 'options': {
                'overlay': {'type': 'dict', 'options': {'use_bgp': {'type': 'dict', 'options': {
                    'enable': {'type': 'bool'}, 'spt_only': {'type': 'bool'}}}}},
                'auto_discovery': {'type': 'dict', 'options': {'vxlan': {'type': 'dict', 'options': {
                    'enable': {'type': 'bool'}, 'inter_as': {'type': 'bool'}}}}},
                'default': {'type': 'dict', 'options': {'vxlan_mcast_group': {'type': 'str'}}},
                'data': {'type': 'dict', 'options': {'vxlan_mcast_group': {'type': 'str'}, 'threshold': {'type': 'int'}}},
            }},
        }},
        'delay': {'type': 'int', 'default': 10}, 'purge': {'type': 'bool', 'default': False},
        'state': {'type': 'str', 'default': 'present', 'choices': ['present', 'absent']},
    }


LegacyIosArgs.argument_spec['vrfs']['options'] = {
    key: value for key, value in LegacyIosArgs.argument_spec.items() if key != 'vrfs'}


class LegacyEosArgs:
    """EOS legacy argument shape, including aggregate entries."""
    _entry: ClassVar[dict] = {
        key: value for key, value in LegacyIosArgs.argument_spec.items()
        if key in ('name', 'rd', 'interfaces', 'associated_interfaces', 'state', 'delay')}
    argument_spec: ClassVar[dict] = {
        **_entry, 'aggregate': {'type': 'list', 'elements': 'dict', 'options': _entry},
        'purge': {'type': 'bool', 'default': False}}
