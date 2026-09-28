# SPDX-License-Identifier: GPL-3.0-or-later
"""ACL read parsers for EOS. Nothing here is registered yet.

Certified by real captures, byte for byte (tests/unit/fixtures/CAPTURE-NOTES.md):
`CERTIFIED` names, per read, the captures each parser reads in full. vEOS-lab 4.36.1F
(the 2026-09-28 probe) and cEOS 4.32.0F (eos-01, P-E9) are both lab platforms.

- `show ip access-lists | json` (`acl.ipv4_list`) and `show ipv6 access-lists | json`
  (`acl.ipv6_list`): `aclList[]` with `name`, `type` (`Ip4Acl`/`Ip6Acl`), `standard`,
  `readonly`, `dynamic`, `countersEnabled`, `implicitRule` and `sequence[]` of
  `{sequenceNumber, text, action, log, counterData, ruleFilter}`. The text is parsed by
  converg's grammar and is the value source; every field `ruleFilter` also carries is
  cross-checked against it, so the device certifies the grammar and
  the name tables rule by rule. Addresses compare as `ip & mask` on both sides; the
  IPv4 mask is a 32-bit integer and the IPv6 mask a prefix length.
- `show ip access-lists summary | json` (`acl.ipv4_summary`) and
  `show ipv6 access-lists summary | json` (`acl.ipv6_summary`): each list's configured
  and active ingress and egress binding points. `attachments` inverts them per binding
  point for the interim decode; `attachment_records` joins the three reads.
- `attachments_from_blocks`: the EOS consumer of the shared `platform.interfaces` read.

A remark is a numbered entry with no `ruleFilter` whose text starts with `remark `; its
`action` is never read (the IPv4 remark carries `"action": "permit"`). `type` is
`standard` or `extended` from the list's `standard` flag (IPv4; None for IPv6). The
rule's `ruleFilter.standard` is not the list type: cEOS 4.32 prints true for a standard
list's rules and vEOS 4.36 prints false. `system` is true for a `readonly` or `dynamic`
list. `implicitRule` gives `implicit_deny` when the device prints it (vEOS 4.36);
cEOS 4.32 prints an empty array, and the field is then absent. `hits` is read only
when `countersEnabled` is true: `counterData: {}` is zero, else `packetCount`.

A repeated list name or sequence number, a missing or mistyped key, and invalid JSON
refuse the read. A rule the grammar cannot read, a name outside its table, a rule
without `ruleFilter` that is not a remark, and a disagreement between the text and
`ruleFilter` are unreadable parts of that list; until ACL reads carry parts they refuse the read
through `settle_parts`, which names each part.
"""
from __future__ import annotations

import json
import re
from collections.abc import Mapping
from ipaddress import IPv4Address, IPv6Address
from typing import Any

from ansible_collections.converg.verify.plugins.plugin_utils.bindings import acl_fields as f
from ansible_collections.converg.verify.plugins.plugin_utils.packs import interface_blocks
from ansible_collections.converg.verify.plugins.plugin_utils.packs.base import PackError
from ansible_collections.converg.verify.plugins.plugin_utils.packs.eos import PLATFORM

_V4_WHERE = f"{PLATFORM.pack_name} {f.IPV4_LIST}"
_V6_WHERE = f"{PLATFORM.pack_name} {f.IPV6_LIST}"
_V4_SUMMARY_WHERE = f"{PLATFORM.pack_name} {f.IPV4_SUMMARY}"
_V6_SUMMARY_WHERE = f"{PLATFORM.pack_name} {f.IPV6_SUMMARY}"

_TYPES = {"ipv4": "Ip4Acl", "ipv6": "Ip6Acl"}  # P-E9 (cEOS 4.32), P-E8 (vEOS 4.36)
_CLOSES_RULE = {"ipv4": "a capture of this rule form (eos-01 or the vEOS probe)",
                "ipv6": "a capture of this rule form (eos-01 or the vEOS probe)"}
_IMPLICIT = {"ipv4": frozenset({"deny ip any any", "deny any"}),
             "ipv6": frozenset({"deny ipv6 any any", "deny any"})}

# Binding points that are not interfaces. Each is certified by P-E9 on cEOS 4.32 and by the
# vEOS captures: `bgp` carries the dynamic `$$arbgp-ttlSec-...$$` list and `control-plane`
# the default control-plane list. Both carry a VRF; a service point is keyed with its VRF.
SERVICE_BINDINGS = frozenset({"bgp", "control-plane"})
_BINDINGS = (("configuredIngressIntfs", "configured_in"),
             ("configuredEgressIntfs", "configured_out"),
             ("activeIngressIntfs", "active_in"), ("activeEgressIntfs", "active_out"))
_WARNING_LIST = re.compile(r"Warning: ACL (?P<name>\S+) ")

# The real captures each parser reads in full, byte for byte (see CAPTURE-NOTES.md).
CERTIFIED = {
    f.IPV4_LIST: "P-E9 on cEOS 4.32.0F; P-E1 to P-E7, P-E5b, P-E6r, P-E6n, P-E9, P-E9u, N-E1, "
                 "N-E2, N-E7, M2, M3, M4 on vEOS-lab 4.36.1F",
    f.IPV6_LIST: "BASE, P-E6n, P-E6r, P-E8, P-E9u on vEOS-lab 4.36.1F",
    f.IPV4_SUMMARY: "P-E9 on cEOS 4.32.0F; P-E3, P-E5, N-E2 (after removal), P-E9, P-E9u, "
                    "P-E9s, MA on vEOS-lab 4.36.1F",
    f.IPV6_SUMMARY: "P-E9, P-E9u, MA on vEOS-lab 4.36.1F",
    interface_blocks.PLATFORM_INTERFACES: "BASE, P-E9, P-E9u, MA and the Vxlan step on "
                                          "vEOS-lab 4.36.1F",
}


def parse_ipv4_lists(raw: str) -> Mapping[str, dict]:
    """Parse `show ip access-lists | json` into list records keyed by list name."""
    return _lists(raw, "ipv4", _V4_WHERE)


def parse_ipv6_lists(raw: str) -> Mapping[str, dict]:
    """Parse `show ipv6 access-lists | json` into list records keyed by list name."""
    return _lists(raw, "ipv6", _V6_WHERE)


def _unique_object(pairs: list[tuple[str, Any]]) -> dict:
    result = {}
    for key, value in pairs:
        if key in result:
            raise PackError(f"duplicate JSON key {key!r}")
        result[key] = value
    return result


def _payload(raw, where) -> list:
    try:
        payload = json.loads(raw, object_pairs_hook=_unique_object)
    except PackError as error:
        raise PackError(f"{where}: {error}") from None
    except (TypeError, ValueError) as error:
        raise PackError(f"{where}: the device did not return valid JSON") from error
    if not isinstance(payload, dict) or not isinstance(payload.get("aclList"), list):
        raise PackError(f"{where}: the JSON has no aclList array")
    return payload["aclList"]


def _get(mapping: Any, key: str, kind, where: str, owner: str):
    """A required JSON key of the expected type. `bool` is never an `int` here."""
    if not isinstance(mapping, dict):
        raise PackError(f"{where}: {owner} is not an object")
    value = mapping.get(key)
    if kind is int:
        ok = isinstance(value, int) and not isinstance(value, bool)
    else:
        ok = isinstance(value, kind)
    if not ok:
        raise PackError(f"{where}: {owner} has no {kind.__name__} {key!r}")
    return value


def _list_head(item: Any, afi: str, where: str) -> tuple[str, bool, bool]:
    """The list name, `standard` and `system`, from the keys every list carries."""
    if not isinstance(item, dict):
        raise PackError(f"{where}: an aclList item is not an object")
    name = item.get("name")
    if not isinstance(name, str) or not name or any(c.isspace() for c in name):
        raise PackError(f"{where}: an aclList item has an invalid name {name!r}")
    owner = f"list {name}"
    list_type = _get(item, "type", str, where, owner)
    if list_type != _TYPES[afi]:
        raise PackError(f"{where}: {owner} has type {list_type!r}, not {_TYPES[afi]!r}")
    standard = _get(item, "standard", bool, where, owner)
    system = f.system_list(name, f.KIND_IP, readonly=_get(item, "readonly", bool, where, owner),
                           dynamic=_get(item, "dynamic", bool, where, owner))
    return name, standard, system


def _lists(raw, afi, where) -> dict[str, dict]:
    lists: dict[str, dict] = {}
    parts: list[dict] = []
    for item in _payload(raw, where):
        name, standard, system = _list_head(item, afi, where)
        if name in lists:
            raise PackError(f"{where}: duplicate list name {name}")
        owner = f"list {name}"
        rules = _get(item, "sequence", list, where, owner)
        counters = _get(item, "countersEnabled", bool, where, owner)
        record = {
            "key": name,
            "kind": f.KIND_IP,
            "present": True,
            "type": ("standard" if standard else "extended") if afi == "ipv4" else None,
            "entries": (),
            "system": system,
            "raw": {},
            "raw_filter_ip": {},
        }
        if counters:
            record["hits"] = {}
        implicit = _implicit_deny(item, afi, where, owner)
        if implicit is not None:
            record["implicit_deny"] = implicit
        entries = []
        for rule in rules:
            entry = _entry(rule, record, afi, standard, where, parts)
            if entry is None:
                entries = None
                break
            entries.append(entry)
        if entries is not None:
            try:
                record["entries"] = f.sorted_entries(entries, f"{where} {name}")
            except f.EntryError as error:
                raise PackError(str(error)) from None
        else:
            for field in ("raw", "raw_filter_ip", "hits"):
                if field in record:
                    record[field] = {}
        lists[name] = record
    return f.settle_parts(where, lists, parts)


def _implicit_deny(item: dict, afi: str, where: str, owner: str) -> bool | None:
    """True when the device prints the implicit deny; None when it prints nothing."""
    rules = _get(item, "implicitRule", list, where, owner)
    if not rules:
        return None
    if len(rules) != 1:
        raise PackError(f"{where}: {owner} prints {len(rules)} implicit rules")
    text = _get(rules[0], "text", str, where, f"{owner} implicitRule")
    if text not in _IMPLICIT[afi] or _get(rules[0], "action", str, where, owner) != "deny":
        raise PackError(f"{where}: {owner} has an unknown implicit rule {text!r}")
    return True


def _entry(rule: Any, record: dict, afi: str, standard: bool, where: str,
           parts) -> dict | None:
    """One rule as a canonical entry, or None when it is an unreadable part."""
    name = record["key"]
    owner = f"list {name} rule"
    seq = _get(rule, "sequenceNumber", int, where, owner)
    owner = f"list {name} rule {seq}"
    text = _get(rule, "text", str, where, owner)

    def unreadable(reason, closes, detail, shown=text):
        parts.append(f.part(name, f.ENTRY_FIELDS, reason, shown, closes, detail))

    try:
        number = f.number(seq, 1, f.SEQUENCE_MAX, "sequence")
        entry = f.parse_rule(text, f.EOS, afi, standard=standard)
    except f.UncertifiedName as error:
        unreadable(f.UNCERTIFIED_NAME, error.closes, f"list {name} rule {seq}: {error}")
        return None
    except f.EntryError as error:
        unreadable(f.UNPLACEABLE_LINE, _CLOSES_RULE[afi],
                   f"list {name} rule {seq} {text!r}: {error}")
        return None
    # A remark has no ruleFilter and its action is never read.
    is_remark = entry["kind"] == "remark"
    if is_remark != ("ruleFilter" not in rule):
        unreadable(f.UNPLACEABLE_LINE, _CLOSES_RULE[afi],
                   f"list {name} rule {seq}: " + (
                       "a remark carries a ruleFilter" if is_remark
                       else "a rule has no ruleFilter"))
        return None
    if not is_remark and "action" in entry:
        found, raw_ip = filter_disagreements(entry, rule, afi, where, owner)
        if found:
            unreadable(f.UNPLACEABLE_LINE, _CLOSES_RULE[afi],
                       f"list {name} rule {seq}: the text and ruleFilter disagree on "
                       f"{', '.join(item.split(':')[0] for item in found)}",
                       f"{text} | ruleFilter {'; '.join(found)}")
            return None
        if raw_ip:
            record["raw_filter_ip"][number] = raw_ip
    if "hits" in record and not is_remark:
        record["hits"][number] = _hits(rule, where, owner)
    record["raw"][number] = text
    return {"seq": number, **entry}


def _hits(rule: dict, where: str, owner: str) -> int:
    """`counterData: {}` is zero hits; else `packetCount` (P-E7)."""
    data = _get(rule, "counterData", dict, where, owner)
    if not data:
        return 0
    return _get(data, "packetCount", int, where, f"{owner} counterData")


# The ruleFilter cross-check ------------------------------------------

_ANY_CODE = 65535  # `icmp.type` and `icmp.code` when every value matches (P-E9)
# TCP header flag bits (RFC 9293). Uncertified: no capture yet prints a flag rule, so the
# encoding is the RFC's. A wrong encoding refuses the rule, never proves it.
_TCP_FLAG_BITS = {"fin": 1, "syn": 2, "rst": 4, "psh": 8, "ack": 16, "urg": 32}
_VALUE_OPERATORS = frozenset({"eq", "neq", "gt", "lt"})
_WIDTH = {"ipv4": 32, "ipv6": 128}
_ADDRESS = {"ipv4": IPv4Address, "ipv6": IPv6Address}


def _full(afi: str) -> int:
    return (1 << _WIDTH[afi]) - 1


def _address_text(value, afi: str) -> tuple[int, int]:
    """A canonical side as `(network, mask)` integers."""
    if value == f.ANY:
        return (0, 0)
    address_type = _ADDRESS[afi]
    if isinstance(value, tuple):
        address, wildcard = value
        mask = ~int(address_type(wildcard)) & _full(afi)
        return (int(address_type(address)) & mask, mask)
    address, length = value.split("/")
    mask = (_full(afi) << (_WIDTH[afi] - int(length))) & _full(afi)
    return (int(address_type(address)) & mask, mask)


def _address_filter(side: Any, afi: str, where: str, owner: str) -> tuple[int, int, str]:
    """`(network, mask, printed ip)`. IPv4 masks are 32-bit integers, IPv6 masks lengths."""
    address = _get(side, "ip", str, where, owner)
    mask = _get(side, "mask", int, where, owner)
    try:
        value = int(_ADDRESS[afi](address))
    except ValueError:
        raise PackError(f"{where}: {owner} has an invalid address {address!r}") from None
    if afi == "ipv6":
        if not 0 <= mask <= 128:
            raise PackError(f"{where}: {owner} has an invalid prefix length {mask}")
        mask = (_full(afi) << (128 - mask)) & _full(afi)
    elif not 0 <= mask <= _full(afi):
        raise PackError(f"{where}: {owner} has an invalid mask {mask}")
    return (value & mask, mask, address)


def _ports_filter(spec: Any, where: str, owner: str):
    oper = _get(spec, "oper", str, where, owner)
    ports = _get(spec, "ports", list, where, owner)
    if any(isinstance(port, bool) or not isinstance(port, int) for port in ports):
        raise PackError(f"{where}: {owner} has a port that is not an integer")
    if oper == "any" and not ports:
        return None
    if oper in ("eq", "neq") and ports:
        return (oper, tuple(sorted(ports)))
    if oper == "range" and len(ports) == 2:
        return ("range", tuple(ports))
    if oper in ("gt", "lt") and len(ports) == 1:
        return (oper, tuple(ports))
    return ("unreadable", oper, tuple(ports))


def _value_filter(spec: Any, where: str, owner: str):
    oper = _get(spec, "oper", str, where, owner)
    value = _get(spec, "value", int, where, owner)
    if oper == "any":
        return None
    if oper in _VALUE_OPERATORS:
        return (oper, (value,))
    return ("unreadable", oper, value)


def _protocol_filter(rule_filter: Any, where: str, owner: str):
    protocol = _get(rule_filter, "protocol", int, where, owner)
    mask = _get(rule_filter, "protoMask", int, where, owner)
    if mask == 0 and protocol == 0:
        return f.ANY
    if mask == 255:
        return protocol
    return ("unreadable", protocol, mask)


def _icmp_filter(spec: Any, where: str, owner: str):
    icmp_type = _get(spec, "type", int, where, owner)
    code = _get(spec, "code", int, where, owner)
    if icmp_type == _ANY_CODE:
        return None if code == _ANY_CODE else ("unreadable", icmp_type, code)
    return (icmp_type, None if code == _ANY_CODE else code)


def _dscp_filter(spec: Any, where: str, owner: str):
    if not _get(spec, "match", bool, where, owner):
        return None
    return _get(spec, "value", int, where, owner)


def _vlan_filter(spec: Any, where: str, owner: str):
    values = [_get(spec, key, int, where, owner) for key in ("id", "mask", "innerId", "innerMask")]
    outer, inner = values[:2], values[2:]
    if not any(values):
        return None
    if any(outer) and not any(inner):
        return (False, *outer)
    if any(inner) and not any(outer):
        return (True, *inner)
    return ("unreadable", *values)


def filter_disagreements(entry: dict, rule: Any, afi: str, where: str,
                         owner: str) -> tuple[list[str], dict]:
    """Every field the text and `ruleFilter` both carry, compared.

    Returns the disagreements, each `field: text X, ruleFilter Y`, and the printed
    `ruleFilter` address of each side whose host bits the text cleared (for example,
    `192.0.2.5/24` prints `192.0.2.0/24` in text and keeps `192.0.2.5` here). A
    non-contiguous wildcard prints the same address in both, so nothing is kept. A
    missing or mistyped `ruleFilter` key refuses the read: the shape is certified by the
    captures, so a different shape is a different software version. IPv6 has no
    `fragments` key; its `ttl` key is not compared, because no capture yet shows what a
    `hop-limit` rule prints there.
    """
    owner = f"{owner} ruleFilter"
    rule_filter = rule["ruleFilter"]
    if not isinstance(rule_filter, dict):
        raise PackError(f"{where}: {owner} is not an object")
    flags = entry.get("tcp_flags", frozenset())
    text_side = {
        "action": entry["action"],
        "log": "log" in entry,
        "protocol": entry.get("protocol", f.ANY),
        "src": _address_text(entry.get("src", f.ANY), afi),
        "dst": _address_text(entry.get("dst", f.ANY), afi),
        "src_ports": entry.get("src_ports"),
        "dst_ports": entry.get("dst_ports"),
        "established": entry.get("established", False),
        "tcp_flags": sum(_TCP_FLAG_BITS[flag] for flag in flags),
        "icmp": entry.get("icmp"),
        "dscp": entry.get("dscp"),
        "tracked": entry.get("tracked", False),
        "nexthop_group": entry.get("nexthop_group"),
        "vlan": entry.get("vlan"),
    }
    source = _address_filter(rule_filter.get("source"), afi, where, f"{owner} source")
    destination = _address_filter(rule_filter.get("destination"), afi, where,
                                  f"{owner} destination")
    nexthop = _get(rule_filter, "nexthopGroup", str, where, owner)
    filter_side = {
        "action": _get(rule, "action", str, where, owner),
        "log": _get(rule, "log", bool, where, owner),
        "protocol": _protocol_filter(rule_filter, where, owner),
        "src": source[:2],
        "dst": destination[:2],
        "src_ports": _ports_filter(rule_filter.get("srcPort"), where, f"{owner} srcPort"),
        "dst_ports": _ports_filter(rule_filter.get("dstPort"), where, f"{owner} dstPort"),
        "established": _get(rule_filter, "established", bool, where, owner),
        "tcp_flags": _get(rule_filter, "tcpFlags", int, where, owner),
        "icmp": _icmp_filter(rule_filter.get("icmp"), where, f"{owner} icmp"),
        "dscp": _dscp_filter(rule_filter.get("dscp"), where, f"{owner} dscp"),
        "tracked": _get(rule_filter, "tracked", bool, where, owner),
        "nexthop_group": nexthop or None,
        "vlan": _vlan_filter(rule_filter.get("vlan"), where, f"{owner} vlan"),
    }
    if afi == "ipv4":
        text_side["ttl"] = entry.get("ttl")
        filter_side["ttl"] = _value_filter(rule_filter.get("ttl"), where, f"{owner} ttl")
        text_side["fragments"] = entry.get("fragments", False)
        filter_side["fragments"] = _get(rule_filter, "fragments", bool, where, owner)
    found = [f"{field}: text {text_side[field]!r}, ruleFilter {filter_side[field]!r}"
             for field in text_side if text_side[field] != filter_side[field]]
    raw_ip = {}
    shown = {word.split("/")[0] for word in rule["text"].split()}
    for side, (network, _mask, printed) in (("src", source), ("dst", destination)):
        if int(_ADDRESS[afi](printed)) != network and printed not in shown:
            raw_ip[side] = printed
    return found, raw_ip


# Attachments: the summary reads ----------------

def parse_ipv4_summary(raw: str) -> Mapping[str, dict]:
    """Parse `show ip access-lists summary | json` into per-list binding records."""
    return _summary(raw, "ipv4", _V4_SUMMARY_WHERE)


def parse_ipv6_summary(raw: str) -> Mapping[str, dict]:
    """Parse `show ipv6 access-lists summary | json` into per-list binding records."""
    return _summary(raw, "ipv6", _V6_SUMMARY_WHERE)


def _points(item: dict, key: str, where: str, owner: str) -> tuple[tuple[str, str | None], ...]:
    """Binding points as `(name, vrf)`. Interface entries carry no `vrf` on vEOS 4.36."""
    points = []
    for point in _get(item, key, list, where, owner):
        name = _get(point, "name", str, where, f"{owner} {key} item")
        vrf = point.get("vrf")
        if vrf is not None and not isinstance(vrf, str):
            raise PackError(f"{where}: {owner} {key} has an invalid item {point!r}")
        if set(point) - {"name", "vrf"} or not name or any(c.isspace() for c in name) or (
                vrf is not None and (not vrf or any(c.isspace() for c in vrf))):
            raise PackError(f"{where}: {owner} {key} has an invalid item {point!r}")
        if (name, vrf) in points:
            raise PackError(f"{where}: {owner} {key} lists {name} in VRF {vrf} twice")
        points.append((name, vrf))
    return tuple(points)


def _warnings(payload: dict, names, where: str) -> dict[str, tuple[str, ...]]:
    """Top-level `warnings`, per list: a warning that names a list belongs to it; any
    other warning belongs to every list."""
    raw = payload.get("warnings", [])
    if not isinstance(raw, list) or not all(isinstance(text, str) for text in raw):
        raise PackError(f"{where}: warnings is not an array of text")
    per_list: dict[str, list[str]] = {name: [] for name in names}
    for text in raw:
        match = _WARNING_LIST.match(text)
        owners = [match.group("name")] if match and match.group("name") in per_list else names
        for name in owners:
            per_list[name].append(text)
    return {name: tuple(texts) for name, texts in per_list.items()}


def _summary(raw, afi, where) -> dict[str, dict]:
    lists: dict[str, dict] = {}
    items = _payload(raw, where)
    for item in items:
        name, standard, system = _list_head(item, afi, where)
        if name in lists:
            raise PackError(f"{where}: duplicate list name {name}")
        owner = f"list {name}"
        length = _get(item, "sequenceLength", int, where, owner)
        if length < 0:
            raise PackError(f"{where}: {owner} has a negative sequenceLength")
        record = {
            "key": name,
            "type": ("standard" if standard else "extended") if afi == "ipv4" else None,
            "system": system,
            "sequence_length": length,
            "hardware_partial": _get(item, "notFullySupportedByHardware", bool, where, owner),
        }
        for json_key, field_name in _BINDINGS:
            record[field_name] = _points(item, json_key, where, owner)
        lists[name] = record
    payload = json.loads(raw)
    for name, texts in _warnings(payload, list(lists), where).items():
        lists[name]["raw_warnings"] = texts
    return lists


def point_key(name: str, vrf: str | None) -> str:
    """The attachment key: the interface name, or a service point with its VRF.

    A service point (`control-plane`, `bgp`) is keyed with its VRF, so a list bound to
    the control plane in two VRFs is two records. An interface is in one VRF.
    """
    if name in SERVICE_BINDINGS:
        return name if vrf is None else f"{name} vrf {vrf}"
    return name


def attachments(summary: Mapping[str, dict], where: str = _V4_SUMMARY_WHERE) -> dict[str, dict]:
    """Invert a parsed summary per binding point: the interim decode before configuration reads.

    Gives `{key: {kind, name, vrf?, in_acl?, out_acl?, in_active?, out_active?,
    raw_warnings}}`. `kind` is `service` for a point in `SERVICE_BINDINGS` and
    `interface` otherwise. A slot the summary fills is a value; a slot it does not fill
    is an absent field, never None, because the summary cannot tell an empty slot from
    an undefined bound list. `vrf` is present only when the
    device prints it. Two lists in one slot, one interface in two VRFs, and an active
    point with no configured slot refuse the read.
    """
    result: dict[str, dict] = {}

    def slot(point, vrf) -> dict:
        key = point_key(point, vrf)
        record = result.setdefault(key, {
            "kind": "service" if point in SERVICE_BINDINGS else "interface", "name": point,
            "raw_warnings": ()})
        if record.setdefault("vrf", vrf) != vrf:
            raise PackError(f"{where}: {point} is bound in VRF {record['vrf']} and VRF {vrf}")
        return record

    for name, item in summary.items():
        for direction in ("in", "out"):
            configured = item[f"configured_{direction}"]
            active = item[f"active_{direction}"]
            for point, vrf in configured:
                record = slot(point, vrf)
                if f"{direction}_acl" in record:
                    raise PackError(f"{where}: {point} has two {direction} lists, "
                                    f"{record[f'{direction}_acl']} and {name}")
                record[f"{direction}_acl"] = name
                record[f"{direction}_active"] = (
                    "active" if (point, vrf) in active else "inactive")
                record["raw_warnings"] = tuple(dict.fromkeys(
                    record["raw_warnings"] + item.get("raw_warnings", ())))
            for point, vrf in active:
                if (point, vrf) not in configured:
                    raise PackError(f"{where}: list {name} is active {direction} on {point} "
                                    f"in VRF {vrf} without a configured binding")
    for record in result.values():
        if record["vrf"] is None:
            del record["vrf"]
    return result


# The three-read join, for decode once configuration reads exist ------------------------

_EOS_SLOT = re.compile(
    r"(?P<family>ip|ipv6) access-group (?P<acl>\S+)(?: (?P<dir>in|out))")
_BLOCK_WHERE = f"{PLATFORM.pack_name} {interface_blocks.PLATFORM_INTERFACES} acl_attachment"


def attachments_from_blocks(blocks: Mapping[str, tuple[str, ...]]) -> dict[str, dict]:
    """The ACL attachments in the parsed EOS `platform.interfaces` read.

    Gives `{afi: {interface: {in_acl, out_acl}}}`, with None in each empty slot: the
    block read shows every configured name, including a list that is not defined
    (P-E9u). An `ip access-group` or `ipv6 access-group` line at the block's top level
    must read fully; a slot filled twice refuses the read.
    """
    result: dict[str, dict[str, dict]] = {"ipv4": {}, "ipv6": {}}
    for interface, lines in blocks.items():
        for afi in f.AFIS:
            result[afi][interface] = {"in_acl": None, "out_acl": None}
        for line in interface_blocks.top_level(lines):
            if not line.startswith(("ip access-group ", "ipv6 access-group ")):
                continue
            slot = _EOS_SLOT.fullmatch(line)
            if slot is None:
                raise PackError(f"{_BLOCK_WHERE}: {interface} has an unreadable attachment "
                                f"line {line!r}")
            afi = "ipv4" if slot.group("family") == "ip" else "ipv6"
            key = f"{slot.group('dir')}_acl"
            if result[afi][interface][key] is not None:
                raise PackError(f"{_BLOCK_WHERE}: {interface} has two {slot.group('family')} "
                                f"{slot.group('dir')} lines")
            result[afi][interface][key] = slot.group("acl")
    return result


def attachment_records(summary: Mapping[str, dict], lists: Mapping[str, dict],
                       slots: Mapping[str, dict], where: str = _V4_SUMMARY_WHERE
                       ) -> dict[str, dict]:
    """Join one family's three reads into attachment records.

    `slots` (one family of `attachments_from_blocks`) gives `in_acl` and `out_acl` per
    interface, complete, including undefined names. The summary gives `in_active` and
    `out_active`: `active` or `inactive` when it lists the point, None when the slot is
    empty or the bound list has no summary entry (an undefined list is never
    programmed). The list read gives `in_defined` and `out_defined` for a filled slot.
    Service points come from the summary alone. A name the summary lists as configured on
    an interface that the block read does not show refuses the join: the two reads
    disagree, and neither can be believed.
    """
    interim = attachments(summary, where)
    result: dict[str, dict] = {}
    for key, record in interim.items():
        if record["kind"] == "service":
            result[key] = dict(record)
            continue
        slot = slots.get(record["name"])
        for direction in ("in", "out"):
            name = record.get(f"{direction}_acl")
            if name is not None and (slot is None or slot[f"{direction}_acl"] != name):
                raise PackError(f"{where}: the summary binds {name} {direction} on "
                                f"{record['name']}, and the interface block does not")
    for interface, slot in slots.items():
        record = dict(interim.get(interface, {"kind": "interface", "name": interface,
                                              "raw_warnings": ()}))
        for direction in ("in", "out"):
            record[f"{direction}_acl"] = slot[f"{direction}_acl"]
            record.setdefault(f"{direction}_active", None)
        result[interface] = record
    for record in result.values():
        for direction in ("in", "out"):
            name = record.get(f"{direction}_acl")
            if name is not None:
                record[f"{direction}_defined"] = name in lists
    return result


PARSERS = {
    f.IPV4_LIST: parse_ipv4_lists,
    f.IPV6_LIST: parse_ipv6_lists,
    f.IPV4_SUMMARY: parse_ipv4_summary,
    f.IPV6_SUMMARY: parse_ipv6_summary,
}
