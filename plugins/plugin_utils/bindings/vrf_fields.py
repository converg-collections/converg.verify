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


def ipv4_unicast_export(export: object) -> dict | None:
    """Legacy single-slot canonicalizer retained for its existing callers.

    Operational evidence can contain distinct plain and family export maps.
    VrfAdapter projects those independently and does not use this helper. This
    helper's historical contract refuses different names in the two spellings.
    """
    if export is None:
        return None
    if not isinstance(export, dict):
        raise FieldFormError(f"export {export!r} is not a mapping")
    plain = export.get("map")
    unicast = (export.get("ipv4") or {}).get("unicast") or {}
    if not isinstance(unicast, dict):
        raise FieldFormError(f"export.ipv4.unicast {unicast!r} is not a mapping")
    named = unicast.get("map")
    for value in (plain, named):
        if value is not None and (not isinstance(value, str) or not value):
            raise FieldFormError(f"export route-map name {value!r} is not text")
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
    """Keep only the operational fields used by the three VRF categories."""
    vrfs, families = {}, {}
    for key, source in parsed['vrfs'].items():
        record = {'key': key, 'present': True, 'rd': source['rd']}
        if 'interfaces' in source:
            record['members'] = sorted(source['interfaces'])
        if ios:
            record.update({name: source[name] for name in ('description', 'vpn_id', 'being_deleted', 'cli_format')})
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
        if 'protocol' in source:
            record['protocol'] = source['protocol']
            record['raw_protocol'] = source.get('raw_protocol', source['protocol'])
        records[key] = record
    parts = []
    for part in getattr(parsed, 'unreadable', ()):
        fields = None if part.fields is None else part.fields & {'protocol', 'raw_protocol', 'ipv4', 'has_ipv4'}
        if fields is None or fields:
            parts.append(c.Unreadable(part.key, fields, part.reason, part.text, part.closes))
    return c.ParseResult(records, tuple(parts))


def ipv6_interface_evidence(parsed):
    """Project whether each interface holds a global IPv6 address of its own.

    The read lists only interfaces with IPv6 enabled, so an interface it omits has none.
    An unnumbered interface borrows another's address and has none of its own.
    """
    records = {key: {'key': key, 'present': True, 'has_ipv6': source.get('has_ipv6') is True}
               for key, source in parsed.items()}
    parts = []
    for part in getattr(parsed, 'unreadable', ()):
        if part.fields is None or 'has_ipv6' in part.fields:
            fields = None if part.fields is None else frozenset({'has_ipv6'})
            parts.append(c.Unreadable(part.key, fields, part.reason, part.text, part.closes))
    return c.ParseResult(records, tuple(parts))


from typing import ClassVar

from ansible_collections.converg.verify.plugins.plugin_utils import engine
from ansible_collections.converg.verify.plugins.plugin_utils.adapting import (
    UnclaimedReasons,
    coverage_paths,
)
from ansible_collections.converg.verify.plugins.plugin_utils.categories import vrf as category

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
        if module == 'vrf_address_family':
            self.state_reasons['replaced'] = ('Exact family route targets need vrf.config; the operational read includes inherited targets.')
        if self.legacy and platform == IOS:
            self.state_reasons['present'] = ('Listed interfaces have membership claims; removal of unlisted members needs absence claims.')
        self.claimed_fields = self._claimed_fields()
        # Names the missing read without retaining any argument value.
        self.unclaimed_read = 'vrf.config'

    def _claimed_fields(self):
        if self.module == 'vrf_interfaces':
            return ('state', 'config[].name', 'config[].vrf_name')
        if self.module == 'vrf_address_family':
            prefix = 'config[].address_families[]'
            paths = ['state', 'config[].name', f'{prefix}.afi', f'{prefix}.safi']
            paths += [f'{prefix}.route_target.{key}' for key in ('export', 'import_config', 'both')]
            paths += [f'{prefix}.route_target.{key}[].rt_value' for key in ('exports', 'imports', 'both_options')]
            paths += [f'{prefix}.{way}.map' for way in ('import_config', 'export')]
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
                     ([f'{prefix}.description', f'{prefix}.vpn.id'] if self.platform == IOS else []))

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
                    output['entries'].append({'category': 'vrf_interface', 'key': name, 'cell': {}, 'values': {'vrf': target}})
                    continue
                if not vrf_key(name):
                    raise ValueError('invalid VRF name')
                if self.module == 'vrf_address_family':
                    self._families(output, entry, name, vrf_fields, entry_index)
                    continue
                values = {'present': True}
                if self.module == 'vrf_global' and self.platform == IOS:
                    values['cli_format'] = 'new'
                for field in ('rd', 'description'):
                    if entry.get(field) is not None and (field != 'description' or self.platform == IOS):
                        values[field] = vrf_fields.route_distinguisher(entry[field]) if field == 'rd' else entry[field]
                        if not isinstance(values[field], str):
                            raise ValueError('invalid text')
                if self.platform == IOS and isinstance(entry.get('vpn'), Mapping) and entry['vpn'].get('id') is not None:
                    values['vpn_id'] = entry['vpn']['id']
                if not (self.legacy and name == 'default'):
                    output['entries'].append({'category': 'vrf', 'key': name, 'cell': {}, 'values': values})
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
                        for member in entry.get(field) or []:
                            output['entries'].append({'category': 'vrf_interface',
                                                     'key': interfaces.canonical(self.platform, member), 'cell': {}, 'values': {'vrf': name}})
            except (ValueError, TypeError, AttributeError):
                output['invalid'].append('config' if not self.legacy else 'name')
        if self.legacy:
            for path in leaves:
                normalized = re.sub(r'\[\d+\]', '[]', path)
                if normalized in self.claimed_fields and not path.endswith('state') and path not in used_leaves:
                    output['gaps'].setdefault(path, 'no_admission_for_leaf')
        return output

    def _families(self, output, entry, name, vrf_fields, entry_index):
        if not entry.get('address_families'):
            output['gaps'][f'config[{entry_index}].name'] = 'no_admission_for_leaf'
        for family_index, family in enumerate(entry.get('address_families') or []):
            prefix = f'config[{entry_index}].address_families[{family_index}]'
            afi, safi = family.get('afi'), family.get('safi', 'unicast')
            cell = {'afi': afi, 'safi': safi}
            if c.Cell.from_dict(cell) not in AF_CELLS:
                raise ValueError('invalid address family')
            values = {'active': True}
            targets = family.get('route_target') or {}
            for way, names in (('rt_export', ('export', 'exports', 'both', 'both_options')),
                               ('rt_import', ('import_config', 'imports', 'both', 'both_options'))):
                found = []
                for key in names:
                    raw = targets.get(key)
                    if raw is None:
                        continue
                    for target_index, item in enumerate(raw if isinstance(raw, list) else [raw]):
                        if isinstance(item, Mapping):
                            if item.get('stitching') is True:
                                # The operational table cannot distinguish stitching targets.
                                for path in output['leaf_paths']:
                                    if path.startswith(f'{prefix}.route_target.{key}[{target_index}].'):
                                        output['gaps'][path] = 'no_reader_for_leaf'
                                continue
                            item = item.get('rt_value')
                        found.append(vrf_fields.route_target(item))
                if found:
                    values[way] = sorted(set(found))
            if output['state'] == 'replaced':
                values.pop('rt_export', None)
                values.pop('rt_import', None)
                output['gaps'].update({path: 'no_reader_for_mode' for path in output['leaf_paths']
                                       if path.startswith(f'{prefix}.route_target.')})
            imp = family.get('import_config') or {}
            nested = (imp.get(afi) or {}).get(safi) or {}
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
            nested = (exp.get(afi) or {}).get(safi) or {}
            if nested.get('map') is not None:
                values['global_export_map'] = nested['map']
            if nested.get('prefix') is not None:
                values['export_limit'] = nested['prefix']
            for path in output['leaf_paths']:
                for way in ('import_config', 'export'):
                    root = f'{prefix}.{way}.'
                    if path.startswith(root) and '.ipv4.' in path and not path.startswith(f'{root}{afi}.{safi}.'):
                        output['gaps'][path] = 'no_reader_for_leaf'
            output['entries'].append({'category': 'vrf_af', 'key': name, 'cell': cell, 'values': values})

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
        return [engine.assert_named(CATEGORIES[e['category']], bindings.get(e['category'], self.platform),
                                    c.SubjectKey(device, c.Cell.from_dict(e['cell']), e['key']), e['values'], state)
                for e in fields['entries']]

    def unclaimed_reasons(self, fields):
        gaps = {path: 'no_reader_for_leaf' for path in fields.get('leaf_paths', ())
                if re.sub(r'\[\d+\]', '[]', path) not in self.claimed_fields and path not in ('state', 'purge', 'delay')}
        gaps.update(fields.get('gaps', {}))
        return UnclaimedReasons(None, gaps)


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
