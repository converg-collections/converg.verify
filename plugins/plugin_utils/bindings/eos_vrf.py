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
  cEOS 4.32.0F for the missing-table form and an empty table only; no capture
  prints an IPv6 connected route yet.

Every parser completes the whole JSON: duplicate object keys, a missing field the
record needs, a wrong type, or a state word outside the published vocabulary is a
PackError naming it. Keys the parser does not read are ignored, so they carry no
claim.
"""
from __future__ import annotations

import json
import re
from collections.abc import Mapping
from ipaddress import ip_network
from typing import Any

from ansible_collections.converg.verify.plugins.plugin_utils.addresses import is_canonical_ipv4
from ansible_collections.converg.verify.plugins.plugin_utils.bindings import vrf_fields as f
from ansible_collections.converg.verify.plugins.plugin_utils.packs.base import PackError
from ansible_collections.converg.verify.plugins.plugin_utils.packs.eos import PLATFORM

_TABLE_WHERE = f"{PLATFORM.pack_name} {f.TABLE_READ}"
_INTERFACES_WHERE = f"{PLATFORM.pack_name} {f.INTERFACES_READ}"
_CONNECTED_WHERE = f"{PLATFORM.pack_name} {f.CONNECTED_READ}"
_CONNECTED6_WHERE = f"{PLATFORM.pack_name} {f.CONNECTED6_READ}"

# `vrfState` words captured. cEOS 4.32.0F printed `up` in every one-second read
# for 20 s after `vrf instance CV_A` and again after `ip routing vrf CV_A` (the
# VRF captures of 2026-09-28): there is no transient word, so `up` is the whole
# certified vocabulary. Until the partial-read type lands, a word outside this set
# refuses the read; after it, the word makes only that VRF's `state` unreadable
# (reason unknown_word).
VRF_STATES = frozenset({"up"})
_VRF_STATE_CLOSES = "a capture that prints the word"  # the polled capture recorded no other word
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
            raise PackError(f"duplicate JSON key {key!r}")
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


def _word(value: str, allowed, where: str, key: str, closes: str = "") -> str:
    if value not in allowed:
        tail = f"; {closes} certifies it" if closes else ""
        raise PackError(f"{where} has an unknown {key} {value!r}{tail}")
    return value


_NAME_FIELDS = {"interfaces": "interfaces", "interfacesV4": "interfaces_v4",
                "interfacesV6": "interfaces_v6"}


def _names(data: dict, key: str, where: str, vrf: str) -> tuple[str, ...]:
    values = _field(data, key, list, where)
    names = []
    for value in values:
        name = f.interface(PLATFORM.platform, value, f"{where} {key}", key=vrf,
                           fields=(_NAME_FIELDS[key],), text=str(value))
        if name in names:
            raise PackError(f"{where} lists {name} twice in {key}")
        names.append(name)
    return tuple(names)


# show vrf | json


def parse_table(raw: str) -> Mapping[str, dict]:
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
    """
    vrfs = _field(_payload(raw, _TABLE_WHERE), "vrfs", dict, _TABLE_WHERE)
    records: dict[str, dict] = {}
    members: dict[str, str] = {}
    for name, data in vrfs.items():
        where = f"{_TABLE_WHERE} VRF {name}"
        record = _vrf(data, where, name)
        for member in record["interfaces"]:
            if member in members:
                raise PackError(f"{where}: interface {member} is also in VRF {members[member]}")
            members[member] = name
        records[name] = record
    return {"vrfs": records, "interfaces": members}


def _vrf(data: Any, where: str, name: str) -> dict:
    rd = _field(data, "routeDistinguisher", str, where)
    protocols = _field(data, "protocols", dict, where)
    unknown = sorted(set(protocols) - set(_FAMILIES))
    if unknown:
        raise PackError(f"{where} has unknown protocol families {unknown}")
    families = {}
    for family in _FAMILIES:
        entry = _field(protocols, family, dict, f"{where} protocols")
        at = f"{where} protocol {family}"
        families[family] = {
            "supported": _field(entry, "supported", bool, at),
            "protocol_state": _word(_field(entry, "protocolState", str, at),
                                    _PROTOCOL_STATES, at, "protocolState"),
            "routing_state": _word(_field(entry, "routingState", str, at),
                                   _PROTOCOL_STATES, at, "routingState"),
        }
    interfaces = _names(data, "interfaces", where, name)
    v4 = _names(data, "interfacesV4", where, name)
    v6 = _names(data, "interfacesV6", where, name)
    stray = sorted((set(v4) | set(v6)) - set(interfaces))
    if stray:
        raise PackError(f"{where} lists {stray} per family but not in interfaces")
    vrf_id = None
    if "vrfId" in data:
        vrf_id = _field(data, "vrfId", int, where)
    return {
        "rd": None if rd == "" else f.checked(where, f.route_distinguisher, rd),
        "state": _word(_field(data, "vrfState", str, where), VRF_STATES, where, "vrfState",
                       _VRF_STATE_CLOSES),
        "vrf_id": vrf_id,
        "protocols": families,
        "interfaces": interfaces,
        "interfaces_v4": v4,
        "interfaces_v6": v6,
    }


def routing_ipv4(record: Mapping) -> str:
    """The schema's `routing_ipv4` value of one parsed VRF record.

    `routingState` `up` is `routing` and `down` is `no routing`. The parser has
    already refused any other word.
    """
    return ROUTING_VALUES[record["protocols"]["ipv4"]["routing_state"]]


# show ip interface | json


def parse_interfaces(raw: str) -> Mapping[str, dict]:
    """Parse `show ip interface | json` into records keyed by canonical interface.

    Every interface the device lists is returned with its VRF name (`default`
    included). A primary address of 0.0.0.0/0 is no IPv4 address. The line
    protocol admits the seven RFC 2863 words; `protocol` is `up` for `up` and
    `down` for every other word, and `raw_protocol` keeps the word.
    """
    interfaces = _field(_payload(raw, _INTERFACES_WHERE), "interfaces", dict, _INTERFACES_WHERE)
    records: dict[str, dict] = {}
    for key, data in interfaces.items():
        name = f.interface(PLATFORM.platform, key, _INTERFACES_WHERE, text=str(key))
        where = f"{_INTERFACES_WHERE} interface {name}"
        if key != name:
            raise PackError(f"{where}: the device key {key!r} is not in canonical form")
        if _field(data, "name", str, where) != key:
            raise PackError(f"{where}: the name field does not match its key")
        if name in records:
            raise PackError(f"{_INTERFACES_WHERE}: duplicate interface {name}")
        vrf = _field(data, "vrf", str, where)
        if not vrf or vrf != vrf.strip():
            raise PackError(f"{where} has an invalid vrf {vrf!r}")
        protocol = _field(data, "lineProtocolStatus", str, where)
        if protocol not in LINE_PROTOCOL:
            raise PackError(f"{where} has an unknown lineProtocolStatus {protocol!r}")
        address = _field(data, "interfaceAddress", dict, where)
        primary = _address(_field(address, "primaryIp", dict, where), where)
        secondary = ()
        if "secondaryIpsOrderedList" in address:
            listed = _field(address, "secondaryIpsOrderedList", list, where)
            secondary = tuple(_address(item, f"{where} secondary") for item in listed)
            if None in secondary or len(set(secondary)) != len(secondary):
                raise PackError(f"{where} has an unset or repeated secondary address")
        records[name] = {
            "vrf": vrf,
            "ipv4": primary,
            "ipv4_secondary": secondary,
            "protocol": LINE_PROTOCOL[protocol],
            "raw_protocol": protocol,
            "interface_status": _field(data, "interfaceStatus", str, where),
        }
    return records


def _address(data: Any, where: str) -> str | None:
    address = _field(data, "address", str, where)
    length = _field(data, "maskLen", int, where)
    if (address, length) == _UNSET:
        return None
    if not is_canonical_ipv4(address) or address == _UNSET[0] or not 0 < length <= 32:
        raise PackError(f"{where} has an invalid address {address!r}/{length!r}")
    return f.checked(where, f.interface_address, address, length)


# show ip route vrf NAME connected | json and show ipv6 route vrf NAME connected | json

_NO_TABLE = {
    4: re.compile(r"IP Routing table for VRF (?P<name>\S+) does not exist\."),
    6: re.compile(r"IPv6 Routing table for VRF (?P<name>\S+) does not exist\."),
}


def parse_connected(raw: str) -> Mapping[str, dict]:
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
    """
    return _connected(raw, _CONNECTED_WHERE, 4)


def parse_connected6(raw: str) -> Mapping[str, dict]:
    """Parse `show ipv6 route vrf NAME connected | json`, the `vrf.connected6` read.

    Same shape and rules as `parse_connected`, for IPv6 prefixes. Certified on cEOS
    4.32.0F for the missing-table form (`IPv6 Routing table for VRF NAME does not
    exist.`, before the VRF exists) and for an empty table (after `vrf instance`). No capture prints an IPv6
    connected route yet, so a route record is uncertified until one does.
    """
    return _connected(raw, _CONNECTED6_WHERE, 6)


def _connected(raw: str, where_read: str, version: int) -> Mapping[str, dict]:
    payload = _payload(raw, where_read)
    if "errors" in payload:
        return _missing_table(payload, where_read, version)
    vrfs = _field(payload, "vrfs", dict, where_read)
    result: dict[str, dict] = {}
    for name, data in vrfs.items():
        where = f"{where_read} VRF {name}"
        routes = {}
        for written, route in _field(data, "routes", dict, where).items():
            prefix = f.checked(where, f.prefix, written)
            if prefix != written:
                raise PackError(f"{where}: route key {written!r} is not in canonical form")
            if ip_network(prefix).version != version:
                raise PackError(f"{where}: route {prefix} is not an IPv{version} prefix")
            routes[prefix] = _route(route, f"{where} route {prefix}", prefix)
        result[name] = {
            "table_exists": True,
            "routing_disabled": _field(data, "routingDisabled", bool, where),
            "all_programmed_hardware": _field(data, "allRoutesProgrammedHardware", bool, where),
            "all_programmed_kernel": _field(data, "allRoutesProgrammedKernel", bool, where),
            "routes": routes,
        }
    return result


def _missing_table(payload: dict, where: str, version: int) -> Mapping[str, dict]:
    errors = _field(payload, "errors", list, where)
    if set(payload) != {"errors"} or len(errors) != 1 or not isinstance(errors[0], str):
        raise PackError(f"{where}: the device returned errors {errors!r}")
    missing = _NO_TABLE[version].fullmatch(errors[0])
    if missing is None:
        raise PackError(f"{where}: the device returned the error {errors[0]!r}")
    return {missing["name"]: {"table_exists": False, "routing_disabled": None,
                              "all_programmed_hardware": None,
                              "all_programmed_kernel": None, "routes": {}}}


def _route(data: Any, where: str, prefix: str) -> dict:
    route_type = _field(data, "routeType", str, where)
    if route_type != "connected":
        raise PackError(f"{where} has route type {route_type!r}, which a connected read "
                        "never prints")
    vias = _field(data, "vias", list, where)
    if len(vias) != 1:
        raise PackError(f"{where} has {len(vias)} vias; a connected route has one")
    via = vias[0]
    if not isinstance(via, dict) or "nexthopAddr" in via:
        raise PackError(f"{where} has a via with a next hop")
    return {
        "type": route_type,
        "interface": f.interface(PLATFORM.platform, _field(via, "interface", str, where),
                                 where, key=prefix, fields=("interface",),
                                 text=str(via.get("interface"))),
        "hw_programmed": _field(data, "hardwareProgrammed", bool, where),
        "kernel_programmed": _field(data, "kernelProgrammed", bool, where),
        "directly_connected": _field(data, "directlyConnected", bool, where),
        "leaked": _field(data, "routeLeaked", bool, where),
    }
