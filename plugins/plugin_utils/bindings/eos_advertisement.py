# SPDX-License-Identifier: GPL-3.0-or-later
"""Router reads of the advertisement claim on EOS.

Three reads, all in the default VRF, IPv4 unicast cell, decoded by the advertisement category. `show ip bgp neighbors N received-routes`
is the Adj-RIB-In from one speaker: it lists a prefix the inbound policy rejected, with
`valid: false`. `show ip bgp P` is the path table for one prefix. `show ip route bgp detail`
lists the RIB entries BGP owns. The session itself comes from the BGP summary read, which the
BGP binding declares. Each parser keeps only the typed fields the router record reads.
"""
from __future__ import annotations

# Exact scalar types reject bool where an integer is required.
# pylint: disable=unidiomatic-typecheck
import json
import re
from collections.abc import Mapping
from typing import Any

from ansible_collections.converg.verify.plugins.plugin_utils import contract as c
from ansible_collections.converg.verify.plugins.plugin_utils.categories.advertisement import (
    CELL,
    PATH_READ,
    RECEIVED_READ,
    RIB_READ,
    is_address,
    is_prefix,
)
from ansible_collections.converg.verify.plugins.plugin_utils.packs.base import PackError
from ansible_collections.converg.verify.plugins.plugin_utils.packs.eos import PLATFORM

REASONS = frozenset({"cell_not_readable", "unknown_word"})

EMPTY_VRF = ("the device returned no VRF section: the VRF does not exist or BGP is disabled in it "
             "(EOS prints the same empty answer for both)")
UNREADABLE_AS_PATH = ("the AS path holds a token that is not an AS number, such as an AS set or a "
                      "confederation segment")
AS_PATH_CLOSES = "P-E-ADV-as-path-token"
VRF_CLOSES = "P-E-BGP-vrf-empty"
# EOS ends the received-routes AS path with the origin code; the path table omits it. The code
# is dropped only when it agrees with the path's own origin field.
ORIGIN_CODES = {"i": "Igp", "e": "Egp", "?": "Incomplete"}
_WORD = re.compile(r"[A-Za-z][A-Za-z0-9]{0,31}")
_AS_NUMBER = re.compile(r"[0-9]{1,10}")


def _unique_object(pairs: list[tuple[str, Any]]) -> dict:
    result = {}
    for key, value in pairs:
        if key in result:
            raise PackError(f"duplicate JSON key (type {type(key).__name__})")
        result[key] = value
    return result


def _fail(read_id: str, text: str) -> PackError:
    return PackError(f"{PLATFORM.pack_name} could not read {read_id}: {text}")


def _section(raw: str, read_id: str) -> Mapping | None:
    """The default VRF section, or None when the device printed no VRF section at all."""
    try:
        payload = json.loads(raw, object_pairs_hook=_unique_object)
    except (TypeError, ValueError) as error:
        raise _fail(read_id, "the device did not return valid JSON") from error
    vrfs = payload.get("vrfs") if isinstance(payload, dict) else None
    if vrfs == {}:
        return None
    if not isinstance(vrfs, dict) or set(vrfs) != {"default"}:
        raise _fail(read_id, "the JSON must hold exactly the default VRF section")
    section = vrfs["default"]
    if not isinstance(section, dict) or section.get("vrf", "default") != "default":
        raise _fail(read_id, "the default VRF section is invalid")
    return section


def _whole_cell(value: dict) -> c.ParseResult:
    return c.ParseResult(value, (c.Unreadable("", None, "cell_not_readable", EMPTY_VRF, VRF_CLOSES),))


def _get(data: Any, name: str, read_id: str, kind: type, where: str) -> Any:
    if not isinstance(data, dict) or name not in data:
        raise _fail(read_id, f"{where} has no {name} field")
    value = data[name]
    if kind is bool and type(value) is not bool:
        raise _fail(read_id, f"{where} {name} is not a boolean")
    if kind is not bool and not isinstance(value, kind):
        raise _fail(read_id, f"{where} {name} has an invalid type")
    return value


def _as_path(text: str, origin: Any) -> list[int] | None:
    """The AS numbers of a printed AS path; None when a token is not an AS number."""
    tokens = text.split()
    if tokens and tokens[-1] in ORIGIN_CODES and ORIGIN_CODES[tokens[-1]] == origin:
        tokens = tokens[:-1]
    if not all(_AS_NUMBER.fullmatch(token) and int(token) <= 4294967295 for token in tokens):
        return None
    return [int(token) for token in tokens]


def _route_entries(section: Mapping, read_id: str, timestamps: bool) -> c.ParseResult:
    entries = _get(section, "bgpRouteEntries", read_id, dict, "the default VRF section")
    paths, parts = {}, []
    for prefix, entry in entries.items():
        if not is_prefix(prefix):
            raise _fail(read_id, "a route entry key is not a canonical IPv4 prefix")
        where = f"route entry {prefix}"
        items, unreadable = [], False
        for path in _get(entry, "bgpRoutePaths", read_id, list, where):
            route_type = _get(path, "routeType", read_id, dict, where)
            peer = _get(_get(path, "peerEntry", read_id, dict, where), "peerAddr", read_id, str, where)
            next_hop = _get(path, "nextHop", read_id, str, where)
            if not is_address(peer) or not is_address(next_hop):
                raise _fail(read_id, f"{where} names a peer or next hop that is not a canonical IPv4 address")
            printed = _get(_get(path, "asPathEntry", read_id, dict, where), "asPath", read_id, str, where)
            as_path = _as_path(printed, route_type.get("origin"))
            unreadable = unreadable or as_path is None
            item = {"peer": peer, "valid": _get(route_type, "valid", read_id, bool, where),
                    "active": _get(route_type, "active", read_id, bool, where),
                    "next_hop": next_hop, "as_path": as_path}
            if timestamps:
                stamp = path.get("timestamp")
                if stamp is not None and (type(stamp) is not int or stamp < 0):
                    raise _fail(read_id, f"{where} timestamp is not an epoch")
                item["timestamp"] = stamp
            items.append(item)
        paths[prefix] = items
        if unreadable:
            parts.append(c.Unreadable(prefix, frozenset({"as_path"}), "unknown_word", UNREADABLE_AS_PATH,
                                      AS_PATH_CLOSES))
    return c.ParseResult({"paths": paths}, tuple(parts))


def parse_received(raw: str) -> c.ParseResult:
    """`show ip bgp neighbors N received-routes | json`: every path the speaker sent, before policy."""
    section = _section(raw, RECEIVED_READ)
    result = _whole_cell({"paths": {}}) if section is None else _route_entries(section, RECEIVED_READ, False)
    return _typed(result, validate_received, RECEIVED_READ)


def parse_path(raw: str) -> c.ParseResult:
    """`show ip bgp P | json`: the paths the router holds for one prefix, from every peer."""
    section = _section(raw, PATH_READ)
    result = _whole_cell({"paths": {}}) if section is None else _route_entries(section, PATH_READ, True)
    return _typed(result, validate_path, PATH_READ)


def parse_rib(raw: str) -> c.ParseResult:
    """`show ip route bgp detail | json`: the RIB entries BGP owns, with their next hops."""
    section = _section(raw, RIB_READ)
    if section is None:
        return _typed(_whole_cell({"routing_disabled": None, "routes": {}}), validate_rib, RIB_READ)
    routes = {}
    for prefix, route in _get(section, "routes", RIB_READ, dict, "the default VRF section").items():
        if not is_prefix(prefix):
            raise _fail(RIB_READ, "a route key is not a canonical IPv4 prefix")
        where = f"route {prefix}"
        route_type = _get(route, "routeType", RIB_READ, str, where)
        if not _WORD.fullmatch(route_type):
            raise _fail(RIB_READ, f"{where} routeType is not a word")
        next_hops = []
        for via in _get(route, "vias", RIB_READ, list, where):
            address = _get(via, "nexthopAddr", RIB_READ, str, where)
            if not is_address(address):
                raise _fail(RIB_READ, f"{where} next hop is not a canonical IPv4 address")
            next_hops.append(address)
        routes[prefix] = {"route_type": route_type, "next_hops": next_hops,
                          "kernel_programmed": _get(route, "kernelProgrammed", RIB_READ, bool, where),
                          "hardware_programmed": _get(route, "hardwareProgrammed", RIB_READ, bool, where)}
    result = c.ParseResult({"routing_disabled": _get(section, "routingDisabled", RIB_READ, bool,
                                                     "the default VRF section"), "routes": routes})
    return _typed(result, validate_rib, RIB_READ)


def _typed(result: c.ParseResult, schema, read_id: str) -> c.ParseResult:
    try:
        schema(result.value)
    except ValueError as error:
        raise _fail(read_id, str(error)) from error
    return result


def _closed(value: Any, names: set[str], label: str) -> Mapping:
    if not isinstance(value, Mapping) or set(value) != names:
        raise ValueError(f"{label} has invalid fields")
    return value


def _validate_paths(value: Any, label: str, timestamps: bool) -> None:
    paths = _closed(value, {"paths"}, label)["paths"]
    if not isinstance(paths, Mapping):
        raise ValueError(f"{label}.paths must be an object")  # noqa: TRY004
    names = {"peer", "valid", "active", "next_hop", "as_path"} | ({"timestamp"} if timestamps else set())
    for prefix, items in paths.items():
        if not is_prefix(prefix) or not isinstance(items, (list, tuple)):
            raise ValueError(f"{label}.paths key or entry is invalid")
        for item in items:
            path = _closed(item, names, f"{label}.paths[{prefix!r}]")
            if not is_address(path["peer"]) or not is_address(path["next_hop"]):
                raise ValueError(f"{label}.paths[{prefix!r}] peer or next hop is invalid")
            if type(path["valid"]) is not bool or type(path["active"]) is not bool:
                raise ValueError(f"{label}.paths[{prefix!r}] flags must be booleans")
            as_path = path["as_path"]
            if as_path is not None and (not isinstance(as_path, (list, tuple)) or any(
                    type(number) is not int or not 0 <= number <= 4294967295 for number in as_path)):
                raise ValueError(f"{label}.paths[{prefix!r}].as_path is invalid")
            stamp = path.get("timestamp")
            if stamp is not None and (type(stamp) is not int or stamp < 0):
                raise ValueError(f"{label}.paths[{prefix!r}].timestamp is invalid")


def validate_received(value: Any) -> None:
    _validate_paths(value, "received", False)


def validate_path(value: Any) -> None:
    _validate_paths(value, "path", True)


def validate_rib(value: Any) -> None:
    rib = _closed(value, {"routing_disabled", "routes"}, "rib")
    if rib["routing_disabled"] is not None and type(rib["routing_disabled"]) is not bool:
        raise ValueError("rib.routing_disabled must be a boolean")
    if not isinstance(rib["routes"], Mapping):
        raise ValueError("rib.routes must be an object")  # noqa: TRY004
    for prefix, route in rib["routes"].items():
        entry = _closed(route, {"route_type", "next_hops", "kernel_programmed", "hardware_programmed"},
                        f"rib.routes[{prefix!r}]")
        if not is_prefix(prefix) or not isinstance(entry["route_type"], str) or not _WORD.fullmatch(entry["route_type"]):
            raise ValueError("rib route key or type is invalid")
        if not isinstance(entry["next_hops"], (list, tuple)) or not all(is_address(a) for a in entry["next_hops"]):
            raise ValueError(f"rib.routes[{prefix!r}].next_hops is invalid")
        if type(entry["kernel_programmed"]) is not bool or type(entry["hardware_programmed"]) is not bool:
            raise ValueError(f"rib.routes[{prefix!r}] programmed flags must be booleans")


READS = (
    c.Read(RECEIVED_READ, CELL, "show ip bgp neighbors {peer} received-routes | json", parse_received, True,
           enumerates=True, key_domain=is_prefix, schema=validate_received, unreadable_reasons=REASONS,
           parameters=("peer",), domains={"peer": is_address}, sources={"peer": "attribute:speaker"}),
    c.Read(PATH_READ, CELL, "show ip bgp {prefix} | json", parse_path, True,
           enumerates=True, key_domain=is_prefix, schema=validate_path, unreadable_reasons=REASONS,
           parameters=("prefix",), domains={"prefix": is_prefix}, sources={"prefix": "attribute:prefix"}),
    c.Read(RIB_READ, CELL, "show ip route bgp detail | json", parse_rib, True,
           enumerates=True, key_domain=is_prefix, schema=validate_rib, unreadable_reasons=frozenset({"cell_not_readable"})),
)

BINDING = c.Binding("advertisement", PLATFORM.platform, READS, (), {})
