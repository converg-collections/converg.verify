# SPDX-License-Identifier: GPL-3.0-or-later
"""VRF read parsers for EOS.

Pure functions over command JSON. Nothing here is registered. The key sets were
first written from published data (cEOS 4.36 captures in batfish/lab-validation,
napalm and nautobot test mocks) and are now re-run byte for byte on the converg
lab captures of 2026-09-28 (tests/unit/fixtures/CAPTURE-NOTES.md):
- `show vrf | json` (`parse_table`): certified on cEOS 4.32.0F (every EOS VRF capture) and
  vEOS-lab 4.36.1F (the Vxlan capture);
- `show ip interface | json` (`parse_interfaces`): certified on cEOS 4.32.0F
  (the capture after `vrf instance`) and vEOS-lab 4.36.1F (the Vxlan capture);
- `show ip route vrf NAME connected | json` (`parse_connected`): certified on
  cEOS 4.32.0F (before the VRF exists, before and after `ip routing vrf`, and
  with the member shut), including the missing-table form;
- `show ipv6 route vrf NAME connected | json` (`parse_connected6`): certified on
  cEOS 4.32.0F for the missing-table form, an empty table, and a connected route
  with IPv6 routing off and on (the 2026-10-07 captures).

Every parser completes the whole JSON: duplicate object keys, a missing field the
record needs or a wrong type is a PackError naming it. Keys the parser does not
read are ignored, so they carry no claim.

A record whose key was read but one of whose values is outside the certified
tables is not a refusal of the read: the parser returns `contract.ParseResult`
with one `contract.Unreadable` part per such value, keeps the record's other
fields, and reads every other record. The cases are an interface name of an
undeclared type (`vrf_fields.UnknownInterfacePart`, reason `uncertified_name`), a
state or protocol word outside its vocabulary (`unknown_word`), and an address
family the model does not hold (`unmodelled_kind`). A field inside the per-family
`protocols` mapping is named `protocols.<family>.<key>` in a part. A parser with no
part returns the bare mapping. `KEY_DOMAINS` names the key space of each read's
parts.
"""
from __future__ import annotations

import json
import re
from collections.abc import Mapping
from ipaddress import ip_network
from typing import Any

from ansible_collections.converg.verify.plugins.plugin_utils import contract as c
from ansible_collections.converg.verify.plugins.plugin_utils.addresses import is_canonical_ipv4
from ansible_collections.converg.verify.plugins.plugin_utils.bindings import vrf_fields as f
from ansible_collections.converg.verify.plugins.plugin_utils.packs.base import PackError
from ansible_collections.converg.verify.plugins.plugin_utils.packs.eos import PLATFORM

_TABLE_WHERE = f"{PLATFORM.pack_name} {f.TABLE_READ}"
_INTERFACES_WHERE = f"{PLATFORM.pack_name} {f.INTERFACES_READ}"
_CONNECTED_WHERE = f"{PLATFORM.pack_name} {f.CONNECTED_READ}"
_CONNECTED6_WHERE = f"{PLATFORM.pack_name} {f.CONNECTED6_READ}"

# EOS printed `deleting` while removing a VRF (vrf-captures-2026-10-28/VE-r017.json).
# Every other uncertified state remains unreadable with reason unknown_word.
VRF_STATES = frozenset({"up", "deleting"})
_VRF_STATE_CLOSES = "a capture that prints the word"
_PROTOCOL_STATES = frozenset({"up", "down"})
_FAMILIES = ("ipv4", "ipv6")
# `routingState` is kept as printed; decode maps it to the `routing_ipv4` values.
ROUTING_VALUES = {"up": "routing", "down": "no routing"}
# RFC 2863 `ifOperStatus`, the documented vocabulary of `lineProtocolStatus`.
# Every word but `up` is a protocol that is not
# up; the raw word is kept. Each word is certified as a capture prints it.
LINE_PROTOCOL = {"up": "up", "down": "down", "testing": "down", "unknown": "down",
                 "dormant": "down", "notPresent": "down", "lowerLayerDown": "down"}
_UNSET = ("0.0.0.0", 0)


def _unique_object(pairs: list[tuple[str, Any]]) -> dict:
    result = {}
    for key, value in pairs:
        if key in result:
            raise PackError(f"duplicate JSON key (type {type(key).__name__})")
        result[key] = value
    return result


def _payload(raw: object, where: str) -> dict:
    if not isinstance(raw, str):
        raise PackError(f"{where}: the output is not text")
    try:
        payload = json.loads(raw, object_pairs_hook=_unique_object)
    except PackError as error:
        raise PackError(f"{where}: {error}") from error
    except ValueError as error:
        raise PackError(f"{where}: the device did not return valid JSON") from error
    if not isinstance(payload, dict):
        raise PackError(f"{where}: the JSON is not an object")
    return payload


def _word(data: Any, key: str, where: str) -> str:
    """A vocabulary word. An empty string is no word of any vocabulary: refused."""
    value = _field(data, key, str, where)
    if not value:
        raise PackError(f"{where} has an empty {key}")
    return value


def _field(data: Any, key: str, kind: type | tuple[type, ...], where: str) -> Any:
    if not isinstance(data, dict):
        raise PackError(f"{where} is not an object")
    if key not in data:
        raise PackError(f"{where} has no {key} field")
    value = data[key]
    if kind is bool:
        valid = isinstance(value, bool)
    elif kind is int:
        valid = isinstance(value, int) and not isinstance(value, bool)
    else:
        valid = isinstance(value, kind)
    if not valid:
        raise PackError(f"{where} field {key} has the wrong type {type(value).__name__}")
    return value


_NAME_FIELDS = {"interfaces": "interfaces", "interfacesV4": "interfaces_v4",
                "interfacesV6": "interfaces_v6"}


def _names(data: dict, key: str, where: str, vrf: str) -> tuple[tuple[str, ...], dict]:
    """A member list: its canonical names, and each name of an undeclared type, as
    printed, with its part."""
    values = _field(data, key, list, where)
    names: list[str] = []
    unknown: dict = {}
    for value in values:
        try:
            name = f.interface(PLATFORM.platform, value, f"{where} {key}", key=vrf,
                               fields=(_NAME_FIELDS[key],), text=str(value))
        except f.UnknownInterfacePart as part:
            if value in unknown:
                raise PackError(f"{where} lists {value} twice in {key}") from part
            unknown[value] = part
            continue
        if name in names:
            raise PackError(f"{where} lists {name} twice in {key}")
        names.append(name)
    return tuple(names), unknown


# show vrf | json


def parse_table(raw: str) -> Mapping[str, dict] | c.ParseResult:
    """Parse `show vrf | json` into VRF records and a member map.

    `vrfs` is keyed by VRF name and includes `default`, as the device prints it;
    the category excludes `default` at decode. An empty RD string is no RD; an RD
    set with `rd` under `vrf instance` prints here (`65002:101` in the VRF
    captures), so `vrf.rd` on EOS reads from this read (the device accepts the line
    with a deprecation note). The read has no description field; description comes
    from the `vrf.config` read. `interfaces` maps each canonical member to its VRF;
    `Management0` is a member like any other. A VRF bound to a VNI lists its dynamic
    VLAN interface (`Vlan4097` in the vEOS Vxlan capture), never `Vxlan1`.
    `routing_state` per family is the printed word (`down` before `ip routing vrf`,
    `up` after, in the VRF captures); `routing_ipv4` maps it to the schema's values.
    A module run that sends nothing leaves the VRF out of this read
    (`eos_vrf_global` merged with a name-only CV_C).

    Parts, each on the VRF that printed it: a member of an undeclared interface type
    leaves each list that prints it (`interfaces`, `interfaces_v4`, `interfaces_v6`)
    unread, and stays out of the member map; the per-family lists are still checked
    against `interfaces`, and a member in two VRFs is still refused, by printed name.
    A `vrfState` word outside `VRF_STATES` leaves `state` unread; a `protocolState`
    or `routingState` word other than `up` and `down` leaves that word unread; an
    address family other than `ipv4` and `ipv6` is not modelled
    (`protocols.<family>`), and the two modelled families are read.
    """
    vrfs = _field(_payload(raw, _TABLE_WHERE), "vrfs", dict, _TABLE_WHERE)
    records: dict[str, dict] = {}
    members: dict[str, str] = {}
    listed: dict[str, str] = {}     # every member, known or not, for the cross-VRF check
    parts: list[c.Unreadable] = []
    for name, data in vrfs.items():
        where = f"{_TABLE_WHERE} VRF {name}"
        record, known, unknown = _vrf(data, where, name, parts)
        for member in (*known, *unknown):
            if member in listed:
                raise PackError(f"{where}: interface {member} is also in VRF {listed[member]}")
            listed[member] = name
        members.update(dict.fromkeys(known, name))
        records[name] = record
    return f.result({"vrfs": records, "interfaces": members}, parts)


def _vrf(data: Any, where: str, name: str,
         parts: list) -> tuple[dict, tuple[str, ...], tuple[str, ...]]:
    """One VRF record, its canonical members, and its members of an undeclared type
    as printed.

    EOS prints vrfState "deleting" with empty members and routingState "up".
    See the EOS VRF deletion captures in tests/unit/fixtures/CAPTURE-NOTES.md.
    """
    rd = _field(data, "routeDistinguisher", str, where)
    protocols = _field(data, "protocols", dict, where)
    for family in sorted(set(protocols) - set(_FAMILIES)):
        parts.append(f.part(name, (f"protocols.{family}",), f.UNMODELLED_KIND, family,
                            "a capture that prints the family, added to the VRF model"))
    families = {}
    for family in _FAMILIES:
        entry = _field(protocols, family, dict, f"{where} protocols")
        at = f"{where} protocol {family}"
        families[family] = {"supported": _field(entry, "supported", bool, at)}
        for key, field in (("protocolState", "protocol_state"),
                           ("routingState", "routing_state")):
            word = _word(entry, key, at)
            if word in _PROTOCOL_STATES:
                families[family][field] = word
            else:
                parts.append(f.unknown_word(name, (f"protocols.{family}.{field}",), word))
    record: dict = {"rd": None if rd == "" else f.checked(where, f.route_distinguisher, rd)}
    state = _word(data, "vrfState", where)
    record["being_deleted"] = state == "deleting"
    if state in VRF_STATES:
        record["state"] = state
    else:
        parts.append(f.unknown_word(name, ("state",), state, _VRF_STATE_CLOSES))
    record["vrf_id"] = _field(data, "vrfId", int, where) if "vrfId" in data else None
    record["protocols"] = families
    lists = {key: _names(data, key, where, name) for key in _NAME_FIELDS}
    printed = {key: set(names) | set(unknown) for key, (names, unknown) in lists.items()}
    stray = sorted((printed["interfacesV4"] | printed["interfacesV6"]) - printed["interfaces"])
    if stray:
        raise PackError(f"{where} lists {stray} per family but not in interfaces")
    for word in lists["interfaces"][1]:
        fields = tuple(_NAME_FIELDS[key] for key, listed in lists.items() if word in listed[1])
        part = lists["interfaces"][1][word]
        parts.append(f.part(name, fields, part.reason, part.text, part.closes))
    for key, (names, unknown) in lists.items():
        if not unknown:
            record[_NAME_FIELDS[key]] = names
    return record, lists["interfaces"][0], tuple(lists["interfaces"][1])


def routing_ipv4(record: Mapping) -> str:
    """The schema's `routing_ipv4` value of one parsed VRF record.

    `routingState` `up` is `routing` and `down` is `no routing`. Any other word is
    a part (`protocols.ipv4.routing_state`) and the key is absent, so this raises
    KeyError; decode reads the parts first.
    """
    return ROUTING_VALUES[record["protocols"]["ipv4"]["routing_state"]]


# show ip interface | json


def parse_interfaces(raw: str) -> Mapping[str, dict] | c.ParseResult:
    """Parse `show ip interface | json` into records keyed by canonical interface.

    Every interface the device lists is returned with its VRF name (`default`
    included). A primary address of 0.0.0.0/0 is no IPv4 address. The line
    protocol admits the seven RFC 2863 words; `protocol` is `up` for `up` and
    `down` for every other word, and `raw_protocol` keeps the word.

    Parts: an interface key of an undeclared type is a whole-record part keyed by
    the name as printed, and nothing in its object is read; a line-protocol word
    outside RFC 2863 leaves `protocol` and `raw_protocol` unread. A known type
    under a key that is not its canonical name is still refused.
    """
    interfaces = _field(_payload(raw, _INTERFACES_WHERE), "interfaces", dict, _INTERFACES_WHERE)
    records: dict[str, dict] = {}
    parts: list[c.Unreadable] = []
    for key, data in interfaces.items():
        try:
            name = f.interface(PLATFORM.platform, key, _INTERFACES_WHERE, text=str(key))
        except f.UnknownInterfacePart as part:
            parts.append(part.unreadable())
            continue
        where = f"{_INTERFACES_WHERE} interface {name}"
        if key != name:
            raise PackError(f"{where}: the device key (type {type(key).__name__}) is not in canonical form")
        if _field(data, "name", str, where) != key:
            raise PackError(f"{where}: the name field does not match its key")
        if name in records:
            raise PackError(f"{_INTERFACES_WHERE}: duplicate interface {name}")
        vrf = _field(data, "vrf", str, where)
        if not vrf or vrf != vrf.strip():
            raise PackError(f"{where} has an invalid vrf (type {type(vrf).__name__})")
        protocol = _word(data, "lineProtocolStatus", where)
        address = _field(data, "interfaceAddress", dict, where)
        primary = _address(_field(address, "primaryIp", dict, where), where)
        secondary = ()
        if "secondaryIpsOrderedList" in address:
            listed = _field(address, "secondaryIpsOrderedList", list, where)
            secondary = tuple(_address(item, f"{where} secondary") for item in listed)
            if None in secondary or len(set(secondary)) != len(secondary):
                raise PackError(f"{where} has an unset or repeated secondary address")
        record = {
            "vrf": vrf,
            "ipv4": primary,
            "ipv4_secondary": secondary,
            "interface_status": _field(data, "interfaceStatus", str, where),
        }
        if protocol in LINE_PROTOCOL:
            record.update(protocol=LINE_PROTOCOL[protocol], raw_protocol=protocol)
        else:
            parts.append(f.unknown_word(name, ("protocol", "raw_protocol"), protocol))
        records[name] = record
    return f.result(records, parts)


def _address(data: Any, where: str) -> str | None:
    address = _field(data, "address", str, where)
    length = _field(data, "maskLen", int, where)
    if (address, length) == _UNSET:
        return None
    if not is_canonical_ipv4(address) or address == _UNSET[0] or not 0 < length <= 32:
        raise PackError(f"{where} has an invalid address (type {type(address).__name__})/(type {type(length).__name__})")
    return f.checked(where, f.interface_address, address, length)


# show ip route vrf NAME connected | json and show ipv6 route vrf NAME connected | json

_NO_TABLE = {
    4: re.compile(r"IP Routing table for VRF (?P<name>\S+) does not exist\."),
    6: re.compile(r"IPv6 Routing table for VRF (?P<name>\S+) does not exist\."),
}


def parse_connected(raw: str) -> Mapping[str, dict] | c.ParseResult:
    """Parse `show ip route vrf NAME connected | json` into per-VRF connected routes.

    The result is keyed by the VRF names the JSON holds, so one parser serves a
    single VRF and `vrf all`; decode picks the VRF of the read's parameter. Each
    record states `table_exists`, `routing_disabled`, the two all-programmed flags
    and `routes` keyed by canonical prefix. An empty `routes` object is an empty
    table (certified by a capture with the member shut). A route whose type is not `connected`, or whose
    via names a next hop, is refused: a connected read never prints one.

    For a VRF that does not exist, cEOS 4.32.0F prints only `{"errors": ["IP
    Routing table for VRF NAME does not exist."]}` (certified by the capture
    before the VRF exists). That is the
    refuting value `table_exists=False` for NAME, with every other field None and
    no route; any other `errors` content is refused.

    `routing_disabled` is True until `ip routing vrf NAME` and False after (the
    captures before and after it). With routing disabled the connected route is
    still listed and programmed, so a present route is not evidence that the VRF routes;
    `routing_ipv4` from `vrf.table` is the routing claim, and this flag agrees
    with it in every capture.

    A route whose via interface type no table declares is a part on that prefix's
    `interface` field; its other fields are read. The part is keyed by the prefix
    alone, which the declared read (one VRF) makes unique; in a `vrf all` output
    two VRFs printing such a route on one prefix give two parts on one key, which
    leaves the field unread in both and never proves more.
    """
    return _connected(raw, _CONNECTED_WHERE, 4)


def parse_connected6(raw: str) -> Mapping[str, dict] | c.ParseResult:
    """Parse `show ipv6 route vrf NAME connected | json`, the `vrf.connected6` read.

    Same shape and rules as `parse_connected`, for IPv6 prefixes. Certified on cEOS
    4.32.0F for the missing-table form (`IPv6 Routing table for VRF NAME does not
    exist.`, before the VRF exists), for an empty table (after `vrf instance`), and for
    a connected route record: `2001:db8:202:1::/64` via Loopback101 is listed with
    IPv6 routing off and on (`vrf-captures-2026-10-07/vr2-*`).
    """
    return _connected(raw, _CONNECTED6_WHERE, 6)


def _connected(raw: str, where_read: str, version: int) -> Mapping[str, dict] | c.ParseResult:
    payload = _payload(raw, where_read)
    if "errors" in payload:
        return _missing_table(payload, where_read, version)
    vrfs = _field(payload, "vrfs", dict, where_read)
    result: dict[str, dict] = {}
    parts: list[c.Unreadable] = []
    for name, data in vrfs.items():
        where = f"{where_read} VRF {name}"
        routes = {}
        for written, route in _field(data, "routes", dict, where).items():
            prefix = f.checked(where, f.prefix, written)
            if prefix != written:
                raise PackError(f"{where}: route key (type {type(written).__name__}) is not in canonical form")
            if ip_network(prefix).version != version:
                raise PackError(f"{where}: route {prefix} is not an IPv{version} prefix")
            routes[prefix] = _route(route, f"{where} route {prefix}", prefix, parts)
        result[name] = {
            "table_exists": True,
            "routing_disabled": _field(data, "routingDisabled", bool, where),
            "all_programmed_hardware": _field(data, "allRoutesProgrammedHardware", bool, where),
            "all_programmed_kernel": _field(data, "allRoutesProgrammedKernel", bool, where),
            "routes": routes,
        }
    return f.result(result, parts)


def _missing_table(payload: dict, where: str, version: int) -> Mapping[str, dict]:
    errors = _field(payload, "errors", list, where)
    if set(payload) != {"errors"} or len(errors) != 1 or not isinstance(errors[0], str):
        raise PackError(f"{where}: the device returned errors (type {type(errors).__name__})")
    missing = _NO_TABLE[version].fullmatch(errors[0])
    if missing is None:
        raise PackError(f"{where}: the device returned the error (type {type(errors[0]).__name__})")
    return {missing["name"]: {"table_exists": False, "routing_disabled": None,
                              "all_programmed_hardware": None,
                              "all_programmed_kernel": None, "routes": {}}}


def _route(data: Any, where: str, prefix: str, parts: list) -> dict:
    route_type = _field(data, "routeType", str, where)
    if route_type != "connected":
        raise PackError(f"{where} has route type (type {type(route_type).__name__}), which a connected read "
                        "never prints")
    vias = _field(data, "vias", list, where)
    if len(vias) != 1:
        raise PackError(f"{where} has {len(vias)} vias; a connected route has one")
    via = vias[0]
    if not isinstance(via, dict) or "nexthopAddr" in via:
        raise PackError(f"{where} has a via with a next hop")
    record = {"type": route_type}
    printed = _field(via, "interface", str, where)
    try:
        record["interface"] = f.interface(PLATFORM.platform, printed, where, key=prefix,
                                          fields=("interface",), text=printed)
    except f.UnknownInterfacePart as part:
        parts.append(part.unreadable())
    record.update({
        "hw_programmed": _field(data, "hardwareProgrammed", bool, where),
        "kernel_programmed": _field(data, "kernelProgrammed", bool, where),
        "directly_connected": _field(data, "directlyConnected", bool, where),
        "leaked": _field(data, "routeLeaked", bool, where),
    })
    return record


# show running-config section ^vrf instance

_CONFIG_WHERE = f"{PLATFORM.pack_name} {f.CONFIG_READ}"
_CONFIG_HEADER = re.compile(r"vrf instance (?P<name>\S+)")
# The arista.eos vrf_global rendering template's two lines, each one slot of the VRF.
_CONFIG_FORMS = (
    (re.compile(r"description (?P<v>.+)"), "description_digest", f.description_digest),
    (re.compile(r"rd (?P<v>\S+)"), "rd", f.config_rd),
)


def _config_line(record: dict, text: str) -> dict | None:
    """The key one modelled line sets, or None for a line no form places or a refused value."""
    for pattern, key, convert in _CONFIG_FORMS:
        match = pattern.fullmatch(text)
        if match is None:
            continue
        try:
            return None if key in record else {key: convert(match["v"])}
        except f.FieldFormError:
            return None
    return None


def parse_config(raw: str) -> Mapping[str, dict] | c.ParseResult:
    """Parse the `vrf instance` blocks of the configuration into the stored projection.

    The command is `show running-config section ^vrf instance`. It cannot print a
    credential: the anchored section filter selects `vrf instance` blocks, which hold no
    credential line in the EOS grammar, and the projection drops every line its grammar
    does not model. The unanchored `section vrf` form (the 2026-09-28 capture) also prints
    interface and `ip routing vrf` lines; they are dropped unread.

    Returns `vrfs` keyed by VRF name, each record holding `key`, `present` and only the
    keys its lines set: `description_digest` (the digest of the description, never the
    text) and `rd`. `address_families` is empty: EOS has no family block here. Lines are
    indented three spaces; any other line inside a block, a value outside its grammar or a
    second line for one slot is a part on the VRF (`vrf_fields.config_part`). The refusals
    are those of `vrf_fields.config_blocks`. No block at all is an empty, complete read.
    """
    vrfs: dict[str, dict] = {}
    parts: list[c.Unreadable] = []
    for block, name, body in f.config_blocks(raw, _CONFIG_WHERE, ("vrf", "instance"), _CONFIG_HEADER):
        record = {"key": name, "present": True}
        for number, indent, text in body:
            if text == "!":
                continue
            values = _config_line(record, text) if indent == 3 else None
            if values is None:
                parts.append(f.config_part(name, block, number, fields=category.VRF_CONFIG_NAMES))
            else:
                record.update(values)
        vrfs[name] = record
    return f.result({"vrfs": vrfs, "address_families": {}}, parts)


# What each read is, for the declarations that register them.

PARSERS = {
    f.TABLE_READ: parse_table,
    f.INTERFACES_READ: parse_interfaces,
    f.CONNECTED_READ: parse_connected,
    f.CONNECTED6_READ: parse_connected6,
    f.CONFIG_READ: parse_config,
}
# The key space of each read's parts (contract.Read.key_domain).
KEY_DOMAINS = {
    f.TABLE_READ: f.vrf_key,
    f.INTERFACES_READ: f.interface_key,
    f.CONNECTED_READ: f.prefix_key,
    f.CONNECTED6_READ: f.prefix_key,
    f.CONFIG_READ: f.vrf_key,
}
# The captures each parser passes on byte for byte, for the reads whose certification is
# not stated above. `vrf.config`: the unanchored `section vrf` form, whose `vrf instance`
# block is printed verbatim; the anchored framing is uncertified until lab capture V5.
CERTIFIED = {
    f.CONFIG_READ: ("vrf-captures-2026-09-28/LE2__eos__062__LE2-04-show-running-config-section-vrf.txt",),
}


from types import SimpleNamespace

from ansible_collections.converg.verify.plugins.plugin_utils.categories import vrf as category


def parse_table_evidence(raw):
    return f.table_evidence(parse_table(raw), ios=False)


def parse_interface_evidence(raw):
    return f.interface_evidence(parse_interfaces(raw))


def parse_connected_evidence(raw):
    return f.eos_connected_evidence(parse_connected(raw))


def parse_connected6_evidence(raw):
    return f.eos_connected_evidence(parse_connected6(raw))


def parse_config_evidence(raw):
    """The configuration projection, checked against its schema before it is returned."""
    parsed = parse_config(raw)
    category.validate_config(getattr(parsed, 'value', parsed))
    return parsed


TABLE = c.Read(f.TABLE_READ, category.EMPTY, 'show vrf | json', parse_table_evidence, True, enumerates=True,
               key_domain=category.CATEGORY.key_domain, schema=category.validate_table)
MEMBERS_READ = c.Read(f.INTERFACES_READ, category.EMPTY, 'show ip interface | json', parse_interface_evidence, True,
                      enumerates=True,
                      key_domain=category.INTERFACE_CATEGORY.key_domain, schema=category.validate_interfaces)
# Parameterised by the VRF the sealed vrf_interface intent names; held by the vrf binding.
CONNECTED_READS = tuple(
    c.Read(read_id, category.EMPTY, command, parse, True, enumerates=False, key_domain=f.prefix_key,
           schema=f.connected_schema(version), parameters=('vrf',), domains={'vrf': f.vrf_parameter},
           sources={'vrf': 'attribute:vrf'})
    for read_id, command, parse, version in (
        (f.CONNECTED_READ, 'show ip route vrf {vrf} connected | json', parse_connected_evidence, 4),
        (f.CONNECTED6_READ, 'show ipv6 route vrf {vrf} connected | json', parse_connected6_evidence, 6)))
# The `vrf instance` blocks; EOS has no family block, so the empty cell only.
CONFIG_READ = c.Read(f.CONFIG_READ, category.EMPTY, 'show running-config section ^vrf instance', parse_config_evidence,
                     True, enumerates=True, key_domain=category.CATEGORY.key_domain, schema=category.validate_config)
# Forms printed in the committed configuration captures. Narrow framing awaits a capture.
CERTIFIED_FORMS = {'vrf.description_digest'}

GLOBAL_ADAPTER = f.VrfAdapter(PLATFORM.platform, 'vrf_global', category.CATEGORY)
LEGACY_ADAPTER = f.VrfAdapter(PLATFORM.platform, 'vrf', category.CATEGORY)
L3_ADAPTER = f.L3Adapter(PLATFORM.platform, category.INTERFACE_CATEGORY)
BINDING = c.Binding(
    'vrf', PLATFORM.platform, (TABLE, CONFIG_READ, MEMBERS_READ, *CONNECTED_READS),
    (*category.admissions(category.CATEGORY, ('present', 'rd'), f.TABLE_READ),
     *category.config_admissions(category.CATEGORY, {'description_digest'})),
    {a.action: a for a in (GLOBAL_ADAPTER, LEGACY_ADAPTER)})
ADDRESS_READS = {'ipv4': f.INTERFACES_READ, 'ipv4_secondary': f.INTERFACES_READ}
ADDRESS_DEFAULTS = {
    name: c.DefaultFill(PLATFORM.platform, value, 'replaced removes this address slot when the task does not name it.')
    for name, value in (('ipv4', None), ('ipv4_secondary', ()))
}
INTERFACE_BINDING = f.InterfaceBinding(
    'vrf_interface', PLATFORM.platform,
    (TABLE, MEMBERS_READ, *CONNECTED_READS), category.interface_admissions(ADDRESS_READS), {L3_ADAPTER.action: L3_ADAPTER},
    kind_reads={**{name: (f.INTERFACES_READ,) for name in (*category.MEMBERSHIP_KINDS, category.ADDRESS)},
                'vrf_interface.member': (f.INTERFACES_READ, f.TABLE_READ),
                category.ROUTED: (f.INTERFACES_READ, f.TABLE_READ)},
    address_defaults=ADDRESS_DEFAULTS)
category.register_interface_defaults(INTERFACE_BINDING)
INTERFACE = SimpleNamespace(__name__=__name__ + '.interface', BINDING=INTERFACE_BINDING)
