# SPDX-License-Identifier: GPL-3.0-or-later
"""Canonical ACL entries, built by one grammar from device text and from task arguments.

A canonical entry is a mapping that holds only the keys that are set:

- `seq` (int), `kind` (`entry` or `remark`), `action` (`permit` or `deny`)
- `protocol`: an IP protocol number, `any` for `ip` and `ipv6`, or
  `("object_group", name)` for an IOS service object group
- `src`, `dst`: `any`, a canonical prefix string (`192.0.2.0/24`, `2001:db8::/32`),
  a pair `(address, wildcard)` for a non-contiguous wildcard (IPv4, and IPv6 on IOS),
  `("object_group", name)`, or `("fqdn", name)` (IOS). Host, /32 (/128) and an all-zero
  wildcard all become the full-length prefix.
- `src_ports`, `dst_ports`, `ttl`, `hop_limit`: `(operator, values)`. `eq` and `neq`
  hold a sorted tuple of numbers; `gt` and `lt` hold one; `range` holds `(low, high)`.
- `tcp_flags` (frozenset), `established`, `fragments`, `fragment_rules`, `tracked`:
  flags, present only when set
- `icmp`: `(type, code)`, with code None when every code matches
- `igmp`, `dscp`, `precedence`, `tos`, `option`: numbers (`option` may be `any-options`)
- `log`, `log_input`: True, or `("cookie", text)`
- `time_range`, `evaluate`, `nexthop_group`: names
- `reflect` (IOS: the reflexive list the entry creates) and `reflect_timeout` (seconds,
  optional)
- `dynamic` (IOS lock-and-key list name) and `dynamic_timeout` (minutes, optional)
- `vlan`: `(inner, id, mask)`
- `remarks` (IOS, ordered tuple of the texts before this entry), `remark` (EOS text, with
  runs of spaces collapsed to one: EOS stores it that way)

`igmp` is adopted into the canonical entry. IOS MAC list entries
have their own small grammar (`parse_mac_rule`) and keys.

Every name that maps to a number goes through a `NameTable`. A table entry is
uncertified until a capture prints both forms on a lab device; `certification` names the
capture per entry, and `open_entries` names the capture that closes an uncertified one.
A name outside a table raises `UncertifiedName`: the parser records the list as an
unreadable part and the builder raises `AdapterFieldError`. A name never compares equal
by guess. A task word the device refused on the version captured raises
`UnavailableWord`, which names the word, that version and the capture that closes it.

Partial reads use `ParseResult` and `Unreadable`. `settle_parts` removes the
unreadable fields or records before returning the remaining value.
"""
from __future__ import annotations

# Bool is not an integer in the canonical evidence schema.
# pylint: disable=unidiomatic-typecheck
import hashlib
import re
import socket
from collections.abc import Mapping
from dataclasses import dataclass, field
from ipaddress import IPv4Address, IPv4Network, IPv6Address, IPv6Network
from types import MappingProxyType
from typing import Any, NoReturn

from ansible_collections.converg.verify.plugins.plugin_utils.adapting import AdapterFieldError
from ansible_collections.converg.verify.plugins.plugin_utils.bindings import (
    eos_acl_tables as eos_tables,
)
from ansible_collections.converg.verify.plugins.plugin_utils.bindings import (
    ios_acl_tables as ios_tables,
)
from ansible_collections.converg.verify.plugins.plugin_utils.contract import ParseResult, Unreadable
from ansible_collections.converg.verify.plugins.plugin_utils.packs.base import PackError

LIST = "acl.list"
# EOS attachment reads: `show ip access-lists summary | json` and
# `show ipv6 access-lists summary | json`. IOS attachments come from the shared
# `platform.interfaces` block read.
IPV4_SUMMARY = "acl.ipv4_summary"
IPV6_SUMMARY = "acl.ipv6_summary"
# IOS MAC lists print under `show access-lists` only. Confirmed read id.
MAC_LIST = "acl.mac_list"
# The configuration read, IOS `show running-config | section access-list`. Confirmed read
# id; admitted with the configuration reads.
CONFIG = "acl.config"

# List kinds. A non-IP kind is keyed `<prefix> <name>`; neither
# vendor accepts a space in a list name, so such a key never collides with a plain name.
KIND_IP = "ip"
KIND_REFLEXIVE = "reflexive"
KIND_ROLE_BASED = "role_based"
KIND_MAC = "mac"
KEY_PREFIX = MappingProxyType({KIND_REFLEXIVE: "reflexive", KIND_ROLE_BASED: "role",
                               KIND_MAC: "mac"})

AFIS = ("ipv4", "ipv6")
ANY = "any"
SEQUENCE_MAX = 2147483647


def remark_digest(text: str) -> str:
    """Hash a remark; groups avoid the evidence-text rule's long-token heuristic."""
    digest = hashlib.sha256(text.encode("utf-8")).hexdigest()
    return "sha256:" + ":".join(digest[index:index + 16] for index in range(0, 64, 16))


def is_remark_digest(value) -> bool:
    """Validate the declared four-group SHA-256 representation."""
    return isinstance(value, str) and re.fullmatch(r"sha256:[0-9a-f]{16}(?::[0-9a-f]{16}){3}", value) is not None


def entries_domain(value) -> bool:
    """Validate canonical entry fields, including opaque remark digests."""
    if not isinstance(value, (list, tuple)):
        return False
    scalar_fields = {"seq", "kind", "action", "protocol", "src", "dst", "icmp", "igmp",
                     "dscp", "precedence", "tos", "option", "log", "log_input", "time_range",
                     "evaluate", "reflect", "reflect_timeout", "dynamic", "dynamic_timeout",
                     "vlan", "nexthop_group", "src_ports", "dst_ports", "ttl", "hop_limit",
                     "tcp_flags", "established", "fragments", "fragment_rules", "tracked",
                     "src_mac", "dst_mac", "ethertype", "cos"}

    def leaf(item, depth=0):
        if item is None or type(item) in (str, int, bool):
            return True
        return isinstance(item, (list, tuple)) and depth < 3 and all(leaf(child, depth + 1) for child in item)

    for entry in value:
        if not isinstance(entry, Mapping) or entry.get("kind") not in ("entry", "remark"):
            return False
        if set(entry) - scalar_fields - {"remark", "remarks"}:
            return False
        if "seq" in entry and (type(entry["seq"]) is not int or not 1 <= entry["seq"] <= SEQUENCE_MAX):
            return False
        if "remark" in entry and not is_remark_digest(entry["remark"]):
            return False
        if "remarks" in entry and (not isinstance(entry["remarks"], (list, tuple)) or not all(
                is_remark_digest(item) for item in entry["remarks"])):
            return False
        if not all(leaf(item) for name, item in entry.items() if name not in ("remark", "remarks")):
            return False
    return True


def validate_config(value):
    """Only family, list key, sequence numbers and grouped remark digests are stored."""
    def invalid():
        raise ValueError("invalid ACL configuration projection")

    if not isinstance(value, Mapping) or set(value) != {"ipv4", "ipv6", "mac"}:
        invalid()
    for lists in value.values():
        if not isinstance(lists, Mapping):
            invalid()
        for key, record in lists.items():
            if not key_domain(key) or not isinstance(record, Mapping) or set(record) != {"remarks", "sequences"}:
                invalid()
            sequences = record["sequences"]
            if not isinstance(sequences, (list, tuple)) or any(type(seq) is not int or not 1 <= seq <= SEQUENCE_MAX for seq in sequences):
                invalid()
            remarks = record["remarks"]
            if not isinstance(remarks, Mapping):
                invalid()
            for seq, digests in remarks.items():
                if (not isinstance(seq, str) or not seq.isascii() or not seq.isdigit()
                        or not 1 <= int(seq) <= SEQUENCE_MAX or str(int(seq)) != seq
                        or not isinstance(digests, (list, tuple)) or not all(is_remark_digest(digest) for digest in digests)):
                    invalid()


def validate_lists(value):
    """Validate the declared list parser projection before retaining evidence."""
    if not isinstance(value, Mapping):
        raise ValueError("invalid ACL list projection")  # noqa: TRY004
    allowed = {"key", "present", "kind", "type", "entries", "system", "hits", "raw",
               "time_range_state", "resolved_entries", "raw_filter_ip", "implicit_deny"}
    for key, record in value.items():
        if not key_domain(key) or not isinstance(record, Mapping) or set(record) - allowed:
            raise ValueError("invalid ACL list record")
        if record.get("key") != key or record.get("present") is not True or type(record.get("system")) is not bool:
            raise ValueError("invalid ACL list identity")
        if record.get("kind") not in (KIND_IP, KIND_REFLEXIVE, KIND_ROLE_BASED, KIND_MAC) or record.get("type") not in (None, "standard", "extended"):
            raise ValueError("invalid ACL list kind")
        for name in ("entries", "resolved_entries"):
            if name == "resolved_entries" and record.get(name) is None:
                continue
            if name in record and not entries_domain(record[name]):
                raise ValueError("invalid ACL entries")
        if "implicit_deny" in record and type(record["implicit_deny"]) is not bool:
            raise ValueError("invalid implicit ACL rule")
        for name in ("hits", "raw", "raw_filter_ip", "time_range_state"):
            if name in record and not isinstance(record[name], Mapping):
                raise ValueError("invalid ACL diagnostic map")


class EntryError(ValueError):
    """A rule or a task argument cannot be turned into a canonical entry."""


class UncertifiedName(EntryError):
    """A name that is not in its vendor's table; `closes` names the capture that adds it."""

    def __init__(self, message: str, closes: str) -> None:
        super().__init__(message)
        self.closes = closes


class UnavailableWord(AdapterFieldError):
    """A task argument word with no certified value on any captured version.

    The device refused the word on the version captured, so a task that uses it fails
    there. Where a task with it succeeds, the intake cannot verify it: `detail` names the
    word, the version that refused it and the capture that closes it.
    """

    def __init__(self, field_path: str, detail: str) -> None:
        super().__init__(field_path)
        self.detail = detail
        self.args = (f"field {field_path} is not verifiable: {detail}",)


@dataclass(frozen=True)
class NameTable:
    """Names a vendor prints or accepts in place of a number.

    `certified_entries` maps each name a lab capture printed with its number to that
    capture. Every other entry is seeded from the named source and is uncertified.
    `open_entries` maps an uncertified entry to the capture that closes it, where that
    capture is known. `certified_by` names the capture that adds a name outside the table.
    """

    name: str
    entries: Mapping[str, Any]
    source: str
    certified_by: str
    certified_entries: Mapping[str, str] = field(
        default_factory=lambda: MappingProxyType({}))
    open_entries: Mapping[str, str] = field(default_factory=lambda: MappingProxyType({}))

    def __post_init__(self) -> None:
        stray = set(self.certified_entries) - set(self.entries)
        if stray:
            raise ValueError(f"{self.name}: certified names outside the table {sorted(stray)}")
        stray = set(self.open_entries) - set(self.entries)
        if stray:
            raise ValueError(f"{self.name}: open names outside the table {sorted(stray)}")
        both = set(self.open_entries) & set(self.certified_entries)
        if both:
            raise ValueError(f"{self.name}: names both certified and open {sorted(both)}")

    @property
    def certified(self) -> bool:
        return set(self.certified_entries) == set(self.entries)

    def certification(self, word: str) -> str | None:
        """The capture that certifies `word`, or None while it is uncertified."""
        self.value(word)
        return self.certified_entries.get(word)

    def value(self, word: str) -> Any:
        try:
            return self.entries[word]
        except KeyError:
            raise UncertifiedName(f"(type {type(word).__name__}) is not in the {self.name} table",
                                  self.certified_by) from None


def _table(name, entries, source, certified_by, certified=None, open_entries=None):
    return NameTable(name, MappingProxyType(dict(entries)), source, certified_by,
                     MappingProxyType(dict(certified or {})),
                     MappingProxyType(dict(open_entries or {})))


# Parts a parser could not read ------------------------------

UNMODELLED_KIND = "unmodelled_kind"
UNCERTIFIED_NAME = "uncertified_name"
UNPLACEABLE_LINE = "unplaceable_line"
UNKNOWN_WORD = "unknown_word"
SESSION_STATE = "session_state"
REASONS = frozenset({UNMODELLED_KIND, UNCERTIFIED_NAME, UNPLACEABLE_LINE, UNKNOWN_WORD,
                     SESSION_STATE})
# The fields of a list record that come from its entry lines. The key, kind, type and
# system fields come from the header rule and stay readable.
ENTRY_FIELDS = frozenset({"entries", "hits", "time_range_state", "resolved_entries", "raw",
                          "raw_filter_ip"})


def part(key: str, fields, reason: str, text: str, closes: str, detail: str) -> dict:
    """One part of a read that could not be read, with the fields `Unreadable` carries.

    `fields` is None for the whole record. `text` is the device text, cut to 200
    characters. `detail` says why, for the refusal message.
    """
    if not isinstance(key, str) or not key:
        raise ValueError("an unreadable part needs its subject key")
    if reason not in REASONS:
        raise ValueError(f"{reason!r} is not a partial-read reason")
    return {"key": key, "fields": None if fields is None else frozenset(fields),
            "reason": reason, "text": text[:200], "closes": closes, "detail": detail}


def settle_parts(where: str, value, parts) -> ParseResult:
    """Keep readable fields and name every gap; never publish an unread value.

    A part without a record key or field scope cannot be placed safely and still
    refuses the read. Structural parser errors also remain whole-read refusals.
    """
    records = json_value(value)
    unreadable = []
    whole = {item["key"] for item in parts if item["fields"] is None}
    for item in parts:
        key, fields = item['key'], item['fields']
        if not isinstance(key, str) or not key or item['reason'] not in REASONS:
            refuse(f"{where}: an unreadable part cannot be placed")
        if key in whole:
            records.pop(key, None)
        elif key not in records or not isinstance(records[key], dict) or not fields:
            refuse(f"{where}: an unreadable part cannot be placed")
        else:
            for name in fields:
                records[key].pop(name, None)
        unreadable.append(Unreadable(key, fields, item['reason'], item['text'],
                                     item['closes'], item['detail']))
    return ParseResult(records, tuple(unreadable))


def refuse(message: str) -> NoReturn:
    raise PackError(message)


# IOS tables are the device's own where the device prints them: the port-name capture on
# ios-01 lists every TCP and UDP port name with its number in `?` help, and the IGMP
# capture entered each type word and read back its number. The ios-01 IPv4 list read (PI6)
# also printed some of them.
PI6 = "P-I6 (ios-01 show ip access-lists, CONVERG_ACL_V4)"
PORT_HELP = ios_tables.PORT_CAPTURE
IGMP_CAPTURE = ios_tables.IGMP_CAPTURE
_IOS_PORT_CLOSES = "an IOS port help capture (`eq ?`) on the IOS version that prints the name"
# TCP 514 has two names in the help, `cmd` and `syslog`. The numeric capture prints
# `cmd`; the `syslog` TCP alias remains uncertified.
_IOS_514_CLOSES = ("a capture on ios-01 that enters `permit tcp any any eq 514` and reads "
                   "which name `show ip access-lists` prints")
# What the ios-01 list read (PI6) and the port capture's CV_PORTS list printed beside the help.
_IOS_TCP_PRINTS = {
    "www": f"; {PI6}: eq 80 prints www",
    "bgp": f"; {PI6}: eq 179 prints bgp",
    "cmd": "; numeric-port read-back: eq 514 prints cmd (ac3-ios_0.txt)",
    # `eq 5001` and `eq 5002` print as numbers: no name on 17.06.05.
    "onep-plain": "; prints as entered, and eq 15001 is refused as its duplicate",
    "onep-tls": "; prints as entered, and eq 15002 is refused as its duplicate",
}
_IOS_UDP_PRINTS = {
    "domain": f"; {PI6}: eq 53 prints domain",
    "bootpc": f"; {PI6}: printed as entered",
    "bootps": f"; {PI6}: printed as entered",
}


def _ios_port_certified(entries: Mapping[str, int], protocol: str, prints: Mapping[str, str],
                        open_names=()) -> dict:
    return {name: f"{PORT_HELP}: {protocol} help lists {name} ({value})" + prints.get(name, "")
            for name, value in entries.items() if name not in open_names}


_IOS_TCP_OPEN = {"syslog": "a numeric TCP 514 capture that prints the alternate syslog spelling"}
IOS_TCP_PORTS = _table("IOS TCP port name", ios_tables.TCP_PORTS, PORT_HELP, _IOS_PORT_CLOSES,
                       _ios_port_certified(ios_tables.TCP_PORTS, "tcp", _IOS_TCP_PRINTS,
                                           _IOS_TCP_OPEN),
                       _IOS_TCP_OPEN)
IOS_UDP_PORTS = _table("IOS UDP port name", ios_tables.UDP_PORTS, PORT_HELP, _IOS_PORT_CLOSES,
                       _ios_port_certified(ios_tables.UDP_PORTS, "udp", _IOS_UDP_PRINTS))

# EOS tables are the device's own: every name vEOS-lab 4.36.1F lists
# in `?` help, each entered as a number and read back (PE6N). All are certified. The list
# read on eos-01 (cEOS 4.32.0F, PE9) also certifies the names its control-plane list prints.
PE6N = "P-E6n (vEOS-lab 4.36.1F prints this name for its number)"
PE9 = "P-E9 (eos-01 cEOS 4.32.0F show ip access-lists | json, default-control-plane-acl)"
_EOS_CLOSES = "a P-E6t and P-E6n capture of this EOS version's name tables"
_EOS_TCP_PE9 = frozenset({"ssh", "telnet", "www", "snmp", "bgp", "https", "msdp", "ldp",
                          "netconf-ssh", "mlag", "nat", "gnmi"})
_EOS_UDP_PE9 = frozenset({"bootps", "bootpc", "ntp", "snmp", "ptp-event", "ptp-general", "rip",
                          "ldp", "lsp-ping", "bfd", "bfd-echo", "mlag", "multihop-bfd",
                          "micro-bfd", "sbfd", "sbfd-initiator"})
_EOS_PROTOCOLS4_PE9 = frozenset({"ip", "icmp", "igmp", "tcp", "udp", "rsvp", "ahp", "ospf", "pim",
                                 "vrrp"})


def _eos_certified(entries, pe9=frozenset(), extra=None) -> dict:
    certified = {name: PE6N + (f"; {PE9}" if name in pe9 else "") for name in entries}
    certified.update(extra or {})
    return certified


EOS_TCP_PORTS = _table("EOS TCP port name", eos_tables.TCP_PORTS, eos_tables.SOURCE,
                       _EOS_CLOSES, _eos_certified(eos_tables.TCP_PORTS, _EOS_TCP_PE9))
EOS_UDP_PORTS = _table("EOS UDP port name", eos_tables.UDP_PORTS, eos_tables.SOURCE,
                       _EOS_CLOSES, _eos_certified(eos_tables.UDP_PORTS, _EOS_UDP_PE9))

# ICMP for IPv4: the message names ios-01 lists in `permit icmp any any ?` (the same words
# as the ios_acls argspec flags, with hyphens), with RFC 792 and RFC 1812 type and code
# numbers. The numeric ICMP capture certifies all 44 names by entering each type and
# code by number and reading back the name the device prints.
_ICMP4 = {
    "administratively-prohibited": (3, 13), "alternate-address": (6, None),
    "conversion-error": (31, None), "dod-host-prohibited": (3, 10),
    "dod-net-prohibited": (3, 9), "echo": (8, None), "echo-reply": (0, None),
    "general-parameter-problem": (12, 0), "host-isolated": (3, 8),
    "host-precedence-unreachable": (3, 14), "host-redirect": (5, 1),
    "host-tos-redirect": (5, 3), "host-tos-unreachable": (3, 12), "host-unknown": (3, 7),
    "host-unreachable": (3, 1), "information-reply": (16, None),
    "information-request": (15, None), "mask-reply": (18, None), "mask-request": (17, None),
    "mobile-redirect": (32, None), "net-redirect": (5, 0), "net-tos-redirect": (5, 2),
    "net-tos-unreachable": (3, 11), "net-unreachable": (3, 0), "network-unknown": (3, 6),
    "no-room-for-option": (12, 2), "option-missing": (12, 1), "packet-too-big": (3, 4),
    "parameter-problem": (12, None), "port-unreachable": (3, 3),
    "precedence-unreachable": (3, 15), "protocol-unreachable": (3, 2),
    "reassembly-timeout": (11, 1), "redirect": (5, None), "router-advertisement": (9, None),
    "router-solicitation": (10, None), "source-quench": (4, None),
    "source-route-failed": (3, 5), "time-exceeded": (11, None), "timestamp-reply": (14, None),
    "timestamp-request": (13, None), "traceroute": (30, None), "ttl-exceeded": (11, 0),
    "unreachable": (3, None),
}
_ICMP4_SOURCE = f"names: {PORT_HELP}, permit icmp any any ?; numbers: RFC 792 and RFC 1812"
_IOS_ICMP4_CLOSES = ("a capture on ios-01 that enters this ICMP type and code by number and "
                     "reads back the name `show ip access-lists` prints")
IOS_ICMP4 = _table("IOS ICMP name", _ICMP4, _ICMP4_SOURCE,
                   "an IOS ICMP help capture (`permit icmp any any ?`) on the IOS version that "
                   "prints the name", {name: "numeric ICMP read-back, ac3-ios_0.txt" for name in _ICMP4})
EOS_ICMP4 = _table("EOS ICMP name", eos_tables.ICMP4, eos_tables.SOURCE, _EOS_CLOSES,
                   _eos_certified(eos_tables.ICMP4))
# eos_acls argspec ICMP words that are not the device word for the same message. The
# argspec documents `mobile_redirect` as "Mobile host redirect", ICMP type 32; vEOS
# names type 32 `mobile-host-redirect` in its `?` help. The module sends `mobile-redirect`, a
# word the vEOS help does not list, so such a task should fail on the device; where it
# succeeds, the intake reads it as type 32.
EOS_ICMP4_ARGSPEC_WORDS = MappingProxyType({"mobile-redirect": "mobile-host-redirect"})
# ICMPv6 names IOS prints in the Genie `show ipv6 access-list` samples, plus the echo and
# error types; numbers from RFC 4443, RFC 4861 and RFC 2710.
IOS_ICMP6 = _table("IOS ICMPv6 name", {
    "unreachable": (1, None), "packet-too-big": (2, None), "time-exceeded": (3, None),
    "parameter-problem": (4, None), "echo-request": (128, None), "echo-reply": (129, None),
    "mld-query": (130, None), "router-solicitation": (133, None),
    "router-advertisement": (134, None), "nd-ns": (135, None), "nd-na": (136, None),
    "redirect": (137, None),
}, "Genie ShowIpv6AccessLists samples; RFC 4443, 4861, 2710", "P-I7 (ios-01 icmp names)")
EOS_ICMP6 = _table("EOS ICMPv6 name", eos_tables.ICMP6, eos_tables.SOURCE, _EOS_CLOSES,
                   _eos_certified(eos_tables.ICMP6))
# IGMP message types as IOS numbers them. ios-01 lists five type words in `permit igmp any
# any ?` and prints each as a number: IOS keeps the low four bits of the IGMP type (0x11
# to 0x15 print as 1 to 5). It takes the numbers 0 to 15 (`<0-15>`) and prints each
# unchanged; it refuses 34, so it cannot match IGMPv3 reports (0x22) by type.
IOS_IGMP = _table(
    "IOS IGMP name", ios_tables.IGMP, IGMP_CAPTURE,
    "an IOS IGMP help capture (`permit igmp any any ?`) on the IOS version that prints the word",
    {word: f"{IGMP_CAPTURE}: {word} prints as {value}"
     + (f"; {PI6}: host-report prints as 2" if word == "host-report" else "")
     for word, value in ios_tables.IGMP.items()})
# The ios_acls argspec IGMP words ios-01 refuses (`% Invalid input`). A task that uses one
# fails on the device. On a version that accepts one, the word is not in the table, so the
# intake cannot verify it and names what closes it (`UnavailableWord`).
IOS_IGMP_REFUSED = MappingProxyType({
    word: (f"{ios_tables.VERSION} refuses IGMP type {word!r} ({IGMP_CAPTURE}), so its number "
           f"is not known; closed by an IGMP help capture (`permit igmp any any ?`) and a "
           f"read-back on the IOS version that accepts it")
    for word in ios_tables.IGMP_REFUSED})

_PROTOCOL_SOURCE = "IANA protocol numbers for each vendor's ACL protocol keywords"
_IOS_PROTOCOLS4 = {
    "ip": ANY, "icmp": 1, "igmp": 2, "ipinip": 4, "tcp": 6, "udp": 17, "gre": 47, "esp": 50,
    "ahp": 51, "eigrp": 88, "ospf": 89, "nos": 94, "pim": 103, "pcp": 108, "sctp": 132,
}
_IOS_PROTOCOLS6 = {
    "ipv6": ANY, "hbh": 0, "tcp": 6, "udp": 17, "esp": 50, "ahp": 51, "icmp": 58, "pcp": 108,
    "sctp": 132,
}
_IOS_PROTOCOL_CLOSES = ("an IOS protocol help capture (`permit ?`) on ios-01 that enters each "
                        "protocol by number and reads back the name it prints")
IOS_PROTOCOLS = {
    "ipv4": _table("IOS IPv4 protocol name", _IOS_PROTOCOLS4, _PROTOCOL_SOURCE,
                   _IOS_PROTOCOL_CLOSES),
    "ipv6": _table("IOS IPv6 protocol name", _IOS_PROTOCOLS6, _PROTOCOL_SOURCE,
                   _IOS_PROTOCOL_CLOSES),
}
# `ip` and `ipv6` match any protocol; the device prints them with `protoMask` 0. `rsvp` on
# IPv6 is outside the number read-back capture (46 was not entered); the vEOS IPv6
# default-control-plane-acl prints `permit rsvp any any` with `ruleFilter.protocol` 46.
_EOS_RSVP6 = "BASE (vEOS-lab 4.36.1F show ipv6 access-lists | json, default-control-plane-acl)"
EOS_PROTOCOLS = {
    "ipv4": _table("EOS IPv4 protocol name", {"ip": ANY, **eos_tables.PROTOCOLS4},
                   eos_tables.SOURCE, _EOS_CLOSES,
                   _eos_certified(eos_tables.PROTOCOLS4, _EOS_PROTOCOLS4_PE9, {"ip": PE9})),
    "ipv6": _table("EOS IPv6 protocol name",
                   {"ipv6": ANY, **eos_tables.PROTOCOLS6, "rsvp": 46},
                   f"{eos_tables.SOURCE}; rsvp from {_EOS_RSVP6}", _EOS_CLOSES,
                   _eos_certified(eos_tables.PROTOCOLS6, extra={
                       "ipv6": "P-E8 (vEOS-lab 4.36.1F, `deny ipv6` with protoMask 0)",
                       "rsvp": _EOS_RSVP6})),
}

_DSCP = {"default": 0, "ef": 46, **{f"cs{n}": 8 * n for n in range(1, 8)},
         **{f"af{c}{d}": 8 * c + 2 * d for c in range(1, 5) for d in range(1, 4)}}
DSCP = _table("DSCP name", _DSCP, "RFC 2474, 2597 and 3246 code points", "P-I6 and P-E6")
PRECEDENCE = _table("IP precedence name", {
    "routine": 0, "priority": 1, "immediate": 2, "flash": 3, "flash-override": 4,
    "critical": 5, "internet": 6, "network": 7,
}, "RFC 791 precedence values", "P-I6")
TOS = _table("IP TOS name", {
    "normal": 0, "min-monetary-cost": 1, "max-reliability": 2, "max-throughput": 4,
    "min-delay": 8,
}, "RFC 1349 TOS values, as named by the ios_acls argspec", "P-I6")
IP_OPTIONS = _table("IP option name", {
    "any-options": "any-options", "eool": 0, "no-op": 1, "record-route": 7, "zsu": 10,
    "mtup": 11, "mtur": 12, "encode": 15, "timestamp": 68, "traceroute": 82,
    "security": 130, "lsr": 131, "ext-security": 133, "com-security": 134, "stream-id": 136,
    "ssr": 137, "visa": 142, "imitd": 144, "ext-ip": 145, "add-ext": 147,
    "router-alert": 148, "sdb": 149, "nsapa": 150, "dps": 151, "ump": 152, "finn": 205,
}, "IANA IP option numbers for the ios_acls argspec option names", "P-I6")

TCP_FLAGS = frozenset({"ack", "fin", "psh", "rst", "syn", "urg"})
PORT_PROTOCOLS = frozenset({6, 17, 132})
_OPERATORS = ("eq", "neq", "gt", "lt", "range")


@dataclass(frozen=True)
class Dialect:
    """One vendor's rule grammar and name tables."""

    platform: str
    protocols: Mapping[str, NameTable]
    ports: Mapping[int, NameTable]
    icmp: Mapping[str, NameTable]
    ipv4_prefix_length: bool
    options: frozenset = field(default_factory=frozenset)


IOS = Dialect(
    "ios", IOS_PROTOCOLS, {6: IOS_TCP_PORTS, 17: IOS_UDP_PORTS},
    {"ipv4": IOS_ICMP4, "ipv6": IOS_ICMP6}, ipv4_prefix_length=False,
    options=frozenset({"log-input", "option", "precedence", "tos", "reflect"}),
)
EOS = Dialect(
    "eos", EOS_PROTOCOLS, {6: EOS_TCP_PORTS, 17: EOS_UDP_PORTS},
    {"ipv4": EOS_ICMP4, "ipv6": EOS_ICMP6}, ipv4_prefix_length=True,
    options=frozenset({"tracked", "nexthop-group", "hop-limit"}),
)
_COMMON_OPTIONS = frozenset({"log", "established", "dscp", "ttl", "fragments", "time-range",
                             *TCP_FLAGS})
KEYWORDS = _COMMON_OPTIONS | IOS.options | EOS.options

# The IOS default lists every ios_acls state skips (cisco.ios 11.4.2 config/acls/acls.py).
# eos_acls 12.2.0 has no such set; EOS system lists are found by their JSON flags.
IOS_SYSTEM_LISTS = frozenset({
    "implicit_deny_v6", "implicit_permit_v6", "preauth_v6",
    "IP-Adm-V4-Int-ACL-global",  # an IOS list name, not a credential. gitleaks:allow
    "implicit_deny", "implicit_permit", "preauth_v4", "sl_def_acl",
})
# Annotations after an IOS list name. Per-user and downloaded lists come from AAA, not
# from configuration.
GENERATED_ANNOTATIONS = frozenset({"per-user", "downloaded"})


def system_list(name: str, kind: str, *, module_set=frozenset(), annotation: str | None = None,
                readonly: bool = False, dynamic: bool = False) -> bool:
    """Whether a list is a system list, by rules (a) to (d).

    (a) the module's own exclusion set, because the module refuses to delete those;
    (b) a `(per-user)` or `(downloaded)` annotation; (c) a reflexive or role-based kind;
    (d) the EOS JSON `readonly` or `dynamic` flag. Rule (e), printed by the list read but
    absent from the configuration read, waits for the `acl.config` read.
    """
    return (name in module_set
            or annotation in GENERATED_ANNOTATIONS
            or kind in (KIND_REFLEXIVE, KIND_ROLE_BASED)
            or readonly is True or dynamic is True)


def list_key(kind: str, name: str) -> str:
    """The subject key: the name for an IP list, `<prefix> <name>` for another kind."""
    if not isinstance(name, str) or not name or any(c.isspace() for c in name):
        raise EntryError(f"list name (type {type(name).__name__}) is empty or holds a space")
    if kind == KIND_IP:
        return name
    return f"{KEY_PREFIX[kind]} {name}"


_DIGITS = re.compile(r"[0-9]+")


# Addresses ------------------------------------------------------------------------------

def number(word: Any, low: int, high: int, what: str) -> int:
    if isinstance(word, bool):
        raise EntryError(f"{what} (type {type(word).__name__}) is not a number")
    if isinstance(word, int):
        value = word
    elif isinstance(word, str) and _DIGITS.fullmatch(word):
        value = int(word)
    else:
        raise EntryError(f"{what} (type {type(word).__name__}) is not a number")
    if not low <= value <= high:
        raise EntryError(f"{what} is outside {low} to {high}")
    return value


def _ipv4(text: Any) -> IPv4Address:
    try:
        return IPv4Address(text)
    except ValueError:
        raise EntryError(f"(type {type(text).__name__}) is not an IPv4 address") from None


def _ipv6(text: Any) -> IPv6Address:
    try:
        return IPv6Address(text)
    except ValueError:
        raise EntryError(f"(type {type(text).__name__}) is not an IPv6 address") from None


def _network(network) -> str:
    return ANY if network.prefixlen == 0 else str(network)


def host(afi: str, text: Any) -> str:
    """A single address, as its full-length prefix."""
    if afi == "ipv4":
        return f"{_ipv4(text)}/32"
    return f"{_ipv6(text)}/128"


def prefix(afi: str, text: Any) -> str:
    """A prefix, with host bits cleared. A zero-length prefix is `any`."""
    if not isinstance(text, str) or text.count("/") != 1:
        raise EntryError(f"(type {type(text).__name__}) is not a prefix")
    address, length = text.split("/")
    try:
        if afi == "ipv4":
            network = IPv4Network((_ipv4(address), number(length, 0, 32, "prefix length")),
                                  strict=False)
        else:
            network = IPv6Network((_ipv6(address), number(length, 0, 128, "prefix length")),
                                  strict=False)
    except ValueError:
        raise EntryError("invalid network prefix") from None
    return _network(network)


def wildcard(address: Any, bits: Any, afi: str = "ipv4"):
    """An address and wildcard: a prefix when contiguous, else a masked pair.

    Bits the wildcard ignores are cleared, so `192.0.2.5 0.0.0.255` and
    `192.0.2.0 0.0.0.255` are the same match set and the same canonical value. IPv6
    takes the same pair form.
    """
    if afi == "ipv4":
        parse, width, address_type, network_type = _ipv4, 32, IPv4Address, IPv4Network
    else:
        parse, width, address_type, network_type = _ipv6, 128, IPv6Address, IPv6Network
    value = int(parse(address))
    mask = int(parse(bits))
    masked = value & ~mask & ((1 << width) - 1)
    if mask & (mask + 1) == 0:
        return _network(network_type((masked, width - mask.bit_length())))
    return (str(address_type(masked)), str(address_type(mask)))


# The text grammar -----------------------------------------------------------------------

class _Words:
    def __init__(self, text: str) -> None:
        self.words = text.split()
        self.index = 0

    def peek(self, offset: int = 0) -> str | None:
        position = self.index + offset
        return self.words[position] if position < len(self.words) else None

    def take(self, what: str) -> str:
        word = self.peek()
        if word is None:
            raise EntryError(f"the rule ends before its {what}")
        self.index += 1
        return word

    def done(self) -> bool:
        return self.index >= len(self.words)


def parse_rule(text: str, dialect: Dialect, afi: str, *, standard: bool | None,
               role_based: bool = False) -> dict:
    """Parse one rule's text, without its sequence number, counters or time-range state.

    `standard` is True for a standard list (its display form), False for an extended or
    IPv6 list, and None where the list type is unknown: a rule whose protocol position
    holds an address is then read as a standard rule. `role_based` reads an IOS
    role-based list rule, which names ports by `src` and `dst` and carries no addresses.
    """
    if not isinstance(text, str) or not text.strip():
        raise EntryError("the rule is empty")
    words = _Words(text)
    first = words.peek()
    if first == "remark":
        return _remark(text, dialect)
    if first == "fragment-rules" and dialect is EOS:
        words.take("keyword")
        _finish(words)
        return {"kind": "entry", "fragment_rules": True}
    if first == "evaluate" and dialect is IOS:
        words.take("keyword")
        name = words.take("reflexive list name")
        _finish(words)
        return {"kind": "entry", "evaluate": name}
    entry: dict[str, Any] = {"kind": "entry"}
    if first == "Dynamic":
        _dynamic_words(words, entry, dialect, standard, role_based)
    action = words.take("action")
    if action not in ("permit", "deny"):
        raise EntryError(f"(type {type(action).__name__}) is not permit or deny")
    entry["action"] = action
    if role_based:
        if dialect is not IOS:
            raise EntryError("role-based lists are IOS only")
        return _role_based(words, entry, dialect, afi)
    if standard is None:
        standard = _is_address_word(words.peek())
    if standard:
        return _standard(words, entry, dialect, afi)
    return _extended(words, entry, dialect, afi)


def _dynamic_words(words: _Words, entry: dict, dialect: Dialect, standard, role_based) -> None:
    """IOS lock-and-key: `Dynamic NAME [timeout N]` before the rule."""
    if dialect is not IOS or standard or role_based:
        raise EntryError("dynamic (lock-and-key) entries appear in IOS extended lists only")
    words.take("keyword")
    entry["dynamic"] = words.take("dynamic list name")
    if words.peek() == "timeout":
        words.take("timeout")
        entry["dynamic_timeout"] = number(words.take("dynamic timeout"), 1, SEQUENCE_MAX,
                                          "dynamic timeout")


_TIME_RANGE_STATE = re.compile(
    r"(?P<rule>.*\btime-range \S+) \((?P<state>active|inactive)\)(?P<rest>.*)")


def split_time_range_state(text: str) -> tuple[str, str | None]:
    """Remove the IOS `(active)` or `(inactive)` word after a time-range name.

    It is the state at the read, not configuration: the parser keeps
    it in the record's `time_range_state` and the canonical entry never carries it.
    """
    match = _TIME_RANGE_STATE.fullmatch(text)
    if match is None:
        return text, None
    rule = match.group("rule") + match.group("rest")
    if _TIME_RANGE_STATE.fullmatch(rule) is not None:
        raise EntryError("the rule prints two time-range states")
    return rule, match.group("state")


def _finish(words: _Words) -> None:
    if not words.done():
        raise EntryError(f"unrecognised word (type {type(words.peek()).__name__})")


def _remark(text: str, dialect: Dialect) -> dict:
    if dialect is not EOS:
        raise EntryError("remarks do not appear in this read")
    words = text.split()
    if len(words) < 2:
        raise EntryError("the remark has no text")
    return {"kind": "remark", "remark": remark_digest(remark_text(" ".join(words[1:])))}


def remark_text(text: str) -> str:
    """An EOS remark as the device stores it: runs of whitespace become one space."""
    return " ".join(text.split())


def _is_address_word(word: str | None) -> bool:
    return word is not None and (word in (ANY, "host") or any(c in word for c in ".:/"))


def _standard(words: _Words, entry: dict, dialect: Dialect, afi: str) -> dict:
    if afi != "ipv4" and dialect is not EOS:
        raise EntryError("IOS standard lists are IPv4 only")
    word = words.take("source")
    if word == ANY:
        entry["src"] = ANY
    elif word == "host":
        entry["src"] = host(afi, words.take("host address"))
    elif afi == "ipv6":
        entry["src"] = prefix(afi, word)
    elif word.endswith(","):
        # IOS display form: `10.4.4.0, wildcard bits 0.0.0.255`
        if words.take("wildcard") != "wildcard" or words.take("bits") != "bits":
            raise EntryError("the standard source is not `address, wildcard bits mask`")
        entry["src"] = wildcard(word[:-1], words.take("wildcard bits"))
    elif "/" in word and dialect.ipv4_prefix_length:
        entry["src"] = prefix(afi, word)
    elif dialect is EOS:
        entry["src"] = wildcard(word, words.take("wildcard"))
    else:
        entry["src"] = host(afi, word)
    while not words.done():
        keyword = words.take("option")
        if keyword != "log" or "log" in entry:
            raise EntryError(f"unrecognised word (type {type(keyword).__name__}) in a standard rule")
        entry["log"] = _log_value(words, dialect)
    return entry


def _extended(words: _Words, entry: dict, dialect: Dialect, afi: str) -> dict:
    if dialect is EOS and words.peek() == "vlan":
        words.take("vlan")
        entry["vlan"] = _vlan_words(words)
    protocol_word = words.take("protocol")
    if protocol_word == "object-group" and dialect is IOS:
        # A service object group in the protocol position. It
        # carries its own ports, so none follow the addresses.
        protocol = ("object_group", words.take("service object group name"))
    else:
        protocol = protocol_number(protocol_word, dialect, afi)
    entry["protocol"] = protocol
    entry["src"] = _address(words, dialect, afi)
    if protocol in PORT_PROTOCOLS and words.peek() in _OPERATORS:
        entry["src_ports"] = _ports(words, protocol, dialect)
    entry["dst"] = _address(words, dialect, afi)
    if protocol in PORT_PROTOCOLS and words.peek() in _OPERATORS:
        entry["dst_ports"] = _ports(words, protocol, dialect)
    icmp = 1 if afi == "ipv4" else 58
    if protocol == icmp:
        _icmp_words(words, entry, dialect.icmp[afi])
    elif protocol == 2 and dialect is IOS:
        _igmp_words(words, entry)
    _options(words, entry, dialect, afi)
    return entry


def _role_based(words: _Words, entry: dict, dialect: Dialect, afi: str) -> dict:
    """A role-based rule: protocol, then `src` and `dst` ports, then options."""
    protocol = protocol_number(words.take("protocol"), dialect, afi)
    entry["protocol"] = protocol
    for side in ("src", "dst"):
        if words.peek() == side:
            words.take(side)
            if protocol not in PORT_PROTOCOLS or words.peek() not in _OPERATORS:
                raise EntryError(f"{side!r} needs a port operator on TCP, UDP or SCTP")
            entry[f"{side}_ports"] = _ports(words, protocol, dialect)
    icmp = 1 if afi == "ipv4" else 58
    if protocol == icmp:
        _icmp_words(words, entry, dialect.icmp[afi])
    elif protocol == 2:
        _igmp_words(words, entry)
    _options(words, entry, dialect, afi)
    return entry


def protocol_number(word: Any, dialect: Dialect, afi: str):
    if isinstance(word, int) or (isinstance(word, str) and _DIGITS.fullmatch(word)):
        return number(word, 0, 255, "protocol")
    return dialect.protocols[afi].value(word)


def _address(words: _Words, dialect: Dialect, afi: str):
    word = words.take("address")
    if word == ANY:
        return ANY
    if word == "host":
        address = words.take("host address")
        if address == "dynamic" and dialect is IOS:
            # How the IOS FQDN list prints a name match (Genie FQDN samples).
            return ("fqdn", words.take("fqdn name"))
        return host(afi, address)
    if word == "object-group":
        return ("object_group", words.take("object group name"))
    if word == "fqdn" and dialect is IOS:
        return ("fqdn", words.take("fqdn name"))
    if afi == "ipv6":
        if "/" in word:
            return prefix(afi, word)
        if dialect is not IOS:
            raise EntryError(f"(type {type(word).__name__}) is not a prefix")
        return wildcard(word, words.take("wildcard"), "ipv6")
    if "/" in word:
        if not dialect.ipv4_prefix_length:
            raise EntryError(f"(type {type(word).__name__}): this vendor prints IPv4 masks as wildcards")
        return prefix(afi, word)
    return wildcard(word, words.take("wildcard"))


def port_value(word: Any, protocol: int, dialect: Dialect) -> int:
    if isinstance(word, int) or (isinstance(word, str) and _DIGITS.fullmatch(word)):
        return number(word, 0, 65535, "port")
    table = dialect.ports.get(protocol)
    if table is None:
        raise EntryError(f"port name (type {type(word).__name__}) for protocol {protocol} has no name table")
    return table.value(word)


def _is_port_word(word: str | None, protocol: int, dialect: Dialect) -> bool:
    if word is None:
        return False
    if _DIGITS.fullmatch(word):
        return True
    table = dialect.ports.get(protocol)
    return table is not None and word in table.entries


def _ports(words: _Words, protocol: int, dialect: Dialect):
    operator = words.take("port operator")
    if operator == "range":
        low = port_value(words.take("range start"), protocol, dialect)
        high = port_value(words.take("range end"), protocol, dialect)
        return port_range(low, high)
    values = [port_value(words.take("port"), protocol, dialect)]
    if operator in ("eq", "neq"):
        while _is_port_word(words.peek(), protocol, dialect):
            values.append(port_value(words.take("port"), protocol, dialect))
    return operator_value(operator, values)


def port_range(low: int, high: int):
    if low > high:
        raise EntryError(f"range {low} {high} is reversed")
    return ("range", (low, high))


def operator_value(operator: str, values) -> tuple:
    if operator in ("eq", "neq"):
        if len(set(values)) != len(values):
            raise EntryError(f"{operator} repeats a value")
        return (operator, tuple(sorted(values)))
    if operator in ("gt", "lt"):
        if len(values) != 1:
            raise EntryError(f"{operator} takes one value")
        return (operator, (values[0],))
    raise EntryError(f"(type {type(operator).__name__}) is not an operator")


def _icmp_words(words: _Words, entry: dict, table: NameTable) -> None:
    word = words.peek()
    if word is None:
        return
    if _DIGITS.fullmatch(word):
        icmp_type = number(words.take("icmp type"), 0, 255, "icmp type")
        code = None
        if words.peek() is not None and _DIGITS.fullmatch(words.peek()):
            code = number(words.take("icmp code"), 0, 255, "icmp code")
        entry["icmp"] = (icmp_type, code)
    elif word in table.entries:
        entry["icmp"] = table.value(words.take("icmp name"))


def _igmp_words(words: _Words, entry: dict) -> None:
    word = words.peek()
    if word is None:
        return
    if _DIGITS.fullmatch(word):
        entry["igmp"] = number(words.take("igmp type"), *ios_tables.IGMP_NUMBERS, "igmp type")
    elif word in IOS_IGMP.entries:
        entry["igmp"] = IOS_IGMP.value(words.take("igmp name"))
    elif word in IOS_IGMP_REFUSED:
        raise UncertifiedName(f"IGMP type (type {type(word).__name__}) is not in the {IOS_IGMP.name} table",
                              IOS_IGMP_REFUSED[word])


def _vlan_words(words: _Words):
    inner = words.peek() == "inner"
    if inner:
        words.take("inner")
    return vlan_value(inner, words.take("vlan id"), words.take("vlan mask"))


def vlan_value(inner: bool, vlan_id: Any, mask: Any):
    vlan = number(vlan_id, 0, 4095, "vlan id")
    if not isinstance(mask, str) or re.fullmatch(r"0[xX][0-9a-fA-F]+|[0-9]+", mask) is None:
        raise EntryError(f"vlan mask (type {type(mask).__name__}) is not a number")
    value = int(mask, 16) if mask[:2].lower() == "0x" else int(mask)
    if value > 0xFFF:
        raise EntryError(f"vlan mask (type {type(mask).__name__}) is wider than 12 bits")
    return (inner, vlan, value)


def _log_value(words: _Words, dialect: Dialect):
    following = words.peek()
    if dialect is IOS and following is not None and following not in KEYWORDS:
        return ("cookie", words.take("log cookie"))
    return True


def _options(words: _Words, entry: dict, dialect: Dialect, afi: str) -> None:
    allowed = _COMMON_OPTIONS | dialect.options
    flags: set[str] = set()
    seen: set[str] = set()
    while not words.done():
        keyword = words.take("option")
        if keyword not in allowed:
            raise EntryError(f"unrecognised word (type {type(keyword).__name__})")
        if keyword in seen:
            raise EntryError(f"{keyword!r} appears twice")
        seen.add(keyword)
        if keyword in TCP_FLAGS or keyword == "established":
            if entry["protocol"] != 6:
                raise EntryError(f"{keyword!r} applies to TCP only")
            if keyword == "established":
                entry["established"] = True
            else:
                flags.add(keyword)
        elif keyword == "log":
            entry["log"] = _log_value(words, dialect)
        elif keyword == "log-input":
            entry["log_input"] = _log_value(words, dialect)
        elif keyword == "fragments":
            entry["fragments"] = True
        elif keyword == "tracked":
            entry["tracked"] = True
        elif keyword == "dscp":
            entry["dscp"] = named_number(words.take("dscp"), DSCP, 63)
        elif keyword == "precedence":
            entry["precedence"] = named_number(words.take("precedence"), PRECEDENCE, 7)
        elif keyword == "tos":
            entry["tos"] = named_number(words.take("tos"), TOS, 15)
        elif keyword == "option":
            entry["option"] = named_number(words.take("option"), IP_OPTIONS, 255)
        elif keyword in ("ttl", "hop-limit"):
            if keyword == "hop-limit" and afi != "ipv6":
                raise EntryError("hop-limit applies to IPv6 only")
            entry[keyword.replace("-", "_")] = _bounded_words(words, keyword)
        elif keyword == "time-range":
            entry["time_range"] = words.take("time range name")
        elif keyword == "nexthop-group":
            entry["nexthop_group"] = words.take("nexthop group name")
        elif keyword == "reflect":
            # IOS `reflect NAME [timeout SECONDS]`: the entry creates reflexive list NAME.
            entry["reflect"] = words.take("reflexive list name")
            if words.peek() == "timeout":
                words.take("timeout")
                entry["reflect_timeout"] = number(words.take("reflect timeout"), 1,
                                                  SEQUENCE_MAX, "reflect timeout")
    if flags:
        entry["tcp_flags"] = frozenset(flags)


def named_number(word: Any, table: NameTable, high: int):
    if isinstance(word, int) or (isinstance(word, str) and _DIGITS.fullmatch(word)):
        return number(word, 0, high, table.name)
    return table.value(word)


def _bounded_words(words: _Words, what: str):
    operator = words.take(f"{what} operator")
    if operator == "range":
        low = number(words.take("range start"), 0, 255, what)
        high = number(words.take("range end"), 0, 255, what)
        return port_range(low, high)
    return operator_value(operator, [number(words.take(what), 0, 255, what)])


# IOS MAC lists ------------------------------------------------------

_MAC = re.compile(r"[0-9a-fA-F]{4}\.[0-9a-fA-F]{4}\.[0-9a-fA-F]{4}")
_HEX = re.compile(r"0[xX][0-9a-fA-F]+|[0-9]+")
_ETHERTYPE_NAME = re.compile(r"[a-z][a-z0-9-]*")
_MAC_OPTIONS = frozenset({"vlan", "cos", "lsap"})
_MAC_ALL = (1 << 48) - 1


def _mac_value(word: Any) -> int:
    if not isinstance(word, str) or _MAC.fullmatch(word) is None:
        raise EntryError(f"(type {type(word).__name__}) is not a MAC address in dotted form")
    return int(word.replace(".", ""), 16)


def _mac_text(value: int) -> str:
    digits = f"{value:012x}"
    return ".".join(digits[index:index + 4] for index in (0, 4, 8))


def _mac_side(words: _Words):
    word = words.take("MAC address")
    if word == ANY:
        return ANY
    if word == "host":
        return _mac_text(_mac_value(words.take("host MAC address")))
    value = _mac_value(word)
    mask = _mac_value(words.take("MAC wildcard"))
    if mask == _MAC_ALL:
        return ANY
    masked = value & ~mask & _MAC_ALL
    if mask == 0:
        return _mac_text(masked)
    return (_mac_text(masked), _mac_text(mask))


def _hex_number(word: Any, high: int, what: str) -> int:
    if not isinstance(word, str) or _HEX.fullmatch(word) is None:
        raise EntryError(f"{what} (type {type(word).__name__}) is not a number")
    value = int(word, 16) if word[:2].lower() == "0x" else int(word)
    if value > high:
        raise EntryError(f"{what} (type {type(word).__name__}) is above {high}")
    return value


def parse_mac_rule(text: str) -> dict:
    """One IOS MAC list rule, without a sequence number.

    `permit|deny <src> <dst> [protocol] [cos N] [vlan N]`. A side is `any`,
    `host MAC`, or `MAC WILDCARD` (a contiguous or masked pair, as for IPv4). The
    protocol is `lsap LSAP MASK`, an ethertype number and mask, or an ethertype name
    right after the destination. Ethertype names are kept as printed: no task
    expresses a MAC list, so nothing compares a name with a number, and the name
    table waits for a capture that prints them. Canonical keys: `action`, `src`, `dst`, `ethertype`
    (name, or `(value, mask)`), `lsap` (`(value, mask)`), `cos`, `vlan_id`.
    """
    if not isinstance(text, str) or not text.strip():
        raise EntryError("the rule is empty")
    words = _Words(text)
    action = words.take("action")
    if action not in ("permit", "deny"):
        raise EntryError(f"(type {type(action).__name__}) is not permit or deny")
    entry: dict[str, Any] = {"kind": "entry", "action": action, "src": _mac_side(words),
                             "dst": _mac_side(words)}
    following = words.peek()
    if following == "lsap":
        words.take("lsap")
        entry["lsap"] = (_hex_number(words.take("lsap"), 0xFFFF, "lsap"),
                         _hex_number(words.take("lsap mask"), 0xFFFF, "lsap mask"))
    elif following is not None and _HEX.fullmatch(following):
        entry["ethertype"] = (_hex_number(words.take("ethertype"), 0xFFFF, "ethertype"),
                              _hex_number(words.take("ethertype mask"), 0xFFFF,
                                          "ethertype mask"))
    elif (following is not None and following not in _MAC_OPTIONS
          and _ETHERTYPE_NAME.fullmatch(following)):
        entry["ethertype"] = words.take("ethertype name")
    while not words.done():
        keyword = words.take("option")
        if keyword not in ("cos", "vlan"):
            raise EntryError(f"unrecognised word (type {type(keyword).__name__})")
        key = "cos" if keyword == "cos" else "vlan_id"
        if key in entry:
            raise EntryError(f"{keyword!r} appears twice")
        entry[key] = number(words.take(keyword), 0, 7 if keyword == "cos" else 4095, keyword)
    return entry


# Task arguments -------------------------------------------------------------------------

def _set(value: Any) -> bool:
    """Ansible fills unset suboptions with None; a False flag is also unset."""
    return value is not None and value is not False and value != {} and value != []


def _only(mapping: Mapping, path: str, allowed) -> dict:
    if not isinstance(mapping, Mapping):
        raise AdapterFieldError(path)
    present = {key: value for key, value in mapping.items() if _set(value)}
    for key in present:
        if key not in allowed:
            raise AdapterFieldError(f"{path}.{key}")
    return present


def _field(path: str, build, *args, **kwargs):
    try:
        return build(*args, **kwargs)
    except EntryError as error:
        raise AdapterFieldError(path) from error


_IOS_ACE_KEYS = frozenset({
    "sequence", "grant", "protocol", "protocol_options", "source", "destination", "dscp",
    "precedence", "tos", "ttl", "option", "enable_fragments", "log", "log_input",
    "time_range", "evaluate", "remarks",
})
_IOS_STANDARD_KEYS = frozenset({"sequence", "grant", "source", "remarks", "log"})
_EOS_ACE_KEYS = frozenset({
    "sequence", "remark", "grant", "line", "protocol", "protocol_options", "source",
    "destination", "ttl", "hop_limit", "fragments", "fragment_rules", "log", "tracked",
    "vlan",
})
_EOS_STANDARD_KEYS = frozenset({"sequence", "grant", "source", "log"})


def ios_list_type(acl: Mapping, afi: str, path: str = "config[].acls[]") -> str | None:
    """The IPv4 list type the task states, or the one ios_acls documents for a number."""
    if afi == "ipv6":
        if _set(acl.get("acl_type")):
            raise AdapterFieldError(f"{path}.acl_type")
        return None
    stated = acl.get("acl_type")
    if _set(stated):
        if stated not in ("standard", "extended"):
            raise AdapterFieldError(f"{path}.acl_type")
        return stated
    name = acl.get("name")
    if isinstance(name, str) and _DIGITS.fullmatch(name):
        number = int(name)
        # The ranges ios_acls documents. A list read on 17.06 prints 1300 as a standard list
        # and 2000 as an extended one.
        if 1 <= number <= 99 or 1300 <= number <= 1999:
            return "standard"
        if 100 <= number <= 199 or 2000 <= number <= 2699:
            return "extended"
    # Named lists need acl_type (module documentation).
    raise AdapterFieldError(f"{path}.acl_type")


def ios_entries(acl: Mapping, afi: str, path: str = "config[].acls[]") -> tuple[dict, ...]:
    """Canonical entries for one `ios_acls` list, in task order."""
    list_type = ios_list_type(acl, afi, path)
    aces = acl.get("aces") or []
    if not isinstance(aces, list):
        raise AdapterFieldError(f"{path}.aces")
    return tuple(ios_entry(ace, afi, list_type, f"{path}.aces[]") for ace in aces)


def ios_entry(ace: Mapping, afi: str, list_type: str | None,
              path: str = "config[].acls[].aces[]") -> dict:
    """One `ios_acls` ace as a canonical entry, by the argument's documented meaning."""
    allowed = _IOS_STANDARD_KEYS if list_type == "standard" else _IOS_ACE_KEYS
    ace = _only(ace, path, allowed)
    entry: dict[str, Any] = {}
    if "sequence" in ace:
        entry["seq"] = _field(f"{path}.sequence", number, ace["sequence"], 1, SEQUENCE_MAX,
                              "sequence")
    remarks = ace.get("remarks")
    if remarks is not None:
        if not isinstance(remarks, list) or not all(
                isinstance(text, str) and text.strip() for text in remarks):
            raise AdapterFieldError(f"{path}.remarks")
        remarks = tuple(remark_digest(text) for text in remarks)
    rule_keys = set(ace) - {"sequence", "remarks"}
    if not rule_keys:
        if remarks is None:
            raise AdapterFieldError(path)
        return {**entry, "kind": "remark", "remarks": remarks}
    entry["kind"] = "entry"
    if "evaluate" in ace:
        if rule_keys != {"evaluate"}:
            raise AdapterFieldError(f"{path}.evaluate")
        entry["evaluate"] = _name(ace["evaluate"], f"{path}.evaluate")
        if remarks is not None:
            entry["remarks"] = remarks
        return entry
    entry["action"] = _grant(ace, path)
    if list_type == "standard":
        entry["src"] = _ios_address(ace.get("source"), afi, 0, f"{path}.source",
                                    standard=True)
        _ios_log(ace, entry, path)
    else:
        _ios_extended(ace, entry, afi, path)
    if remarks is not None:
        entry["remarks"] = remarks
    return entry


def _grant(ace: Mapping, path: str) -> str:
    grant = ace.get("grant")
    if grant not in ("permit", "deny"):
        raise AdapterFieldError(f"{path}.grant")
    return grant


def _name(value: Any, path: str) -> str:
    if not isinstance(value, str) or not value or any(c.isspace() for c in value):
        raise AdapterFieldError(path)
    return value


def _ios_protocol(ace: Mapping, afi: str, path: str):
    """The protocol and its option dict, from `protocol` and `protocol_options`."""
    stated = None
    if "protocol" in ace:
        stated = _field(f"{path}.protocol", protocol_number, ace["protocol"], IOS, afi)
    options = ace.get("protocol_options")
    if options is None:
        if stated is None:
            raise AdapterFieldError(f"{path}.protocol")
        return stated, None
    options = {key: value for key, value in options.items() if _set(value)}
    if len(options) != 1:
        raise AdapterFieldError(f"{path}.protocol_options")
    (key, value), = options.items()
    if key == "protocol_number":
        derived = _field(f"{path}.protocol_options.protocol_number", number, value, 0, 255,
                         "protocol")
        detail = None
    else:
        derived = _field(f"{path}.protocol_options.{key}", IOS.protocols[afi].value, key)
        detail = value if isinstance(value, Mapping) else None
        if detail is None and value is not True:
            raise AdapterFieldError(f"{path}.protocol_options.{key}")
    if stated is not None and stated != derived:
        raise AdapterFieldError(f"{path}.protocol")
    return derived, detail


def _ios_extended(ace: Mapping, entry: dict, afi: str, path: str) -> None:
    protocol, detail = _ios_protocol(ace, afi, path)
    entry["protocol"] = protocol
    for side, key in (("source", "src"), ("destination", "dst")):
        spec = ace.get(side)
        entry[key] = _ios_address(spec, afi, protocol, f"{path}.{side}")
        ports = (spec or {}).get("port_protocol")
        if _set(ports):
            entry[f"{key}_ports"] = _ios_ports(ports, protocol, f"{path}.{side}.port_protocol")
    if detail is not None:
        options_path = f"{path}.protocol_options"
        if protocol == 6:
            flags = _true_flags(detail, TCP_FLAGS | {"established"}, f"{options_path}.tcp")
            if "established" in flags:
                entry["established"] = True
                flags.discard("established")
            if flags:
                entry["tcp_flags"] = frozenset(flags)
        elif protocol in (1, 58):
            names = _true_flags(detail, None, f"{options_path}.icmp")
            if len(names) != 1:
                raise AdapterFieldError(f"{options_path}.icmp")
            entry["icmp"] = _field(f"{options_path}.icmp", IOS.icmp[afi].value, names.pop())
        elif protocol == 2:
            names = _true_flags(detail, None, f"{options_path}.igmp")
            if len(names) != 1:
                raise AdapterFieldError(f"{options_path}.igmp")
            name = names.pop()
            if name in IOS_IGMP_REFUSED:
                raise UnavailableWord(f"{options_path}.igmp.{name.replace('-', '_')}",
                                      IOS_IGMP_REFUSED[name])
            entry["igmp"] = _field(f"{options_path}.igmp", IOS_IGMP.value, name)
        elif any(_set(value) for value in detail.values()):
            raise AdapterFieldError(options_path)
    if "dscp" in ace:
        entry["dscp"] = _field(f"{path}.dscp", named_number, str(ace["dscp"]), DSCP, 63)
    if "precedence" in ace:
        entry["precedence"] = _field(f"{path}.precedence", named_number,
                                     str(ace["precedence"]), PRECEDENCE, 7)
    if "tos" in ace:
        entry["tos"] = _ios_tos(ace["tos"], f"{path}.tos")
    if "ttl" in ace:
        entry["ttl"] = _bounded(ace["ttl"], 255, f"{path}.ttl")
    if "option" in ace:
        names = _true_flags(ace["option"], None, f"{path}.option")
        if len(names) != 1:
            raise AdapterFieldError(f"{path}.option")
        entry["option"] = _field(f"{path}.option", IP_OPTIONS.value, names.pop())
    if "enable_fragments" in ace:
        entry["fragments"] = True
    _ios_log(ace, entry, path)
    if "time_range" in ace:
        entry["time_range"] = _name(ace["time_range"], f"{path}.time_range")


def _true_flags(mapping: Any, allowed, path: str) -> set[str]:
    if not isinstance(mapping, Mapping):
        raise AdapterFieldError(path)
    names = set()
    for key, value in mapping.items():
        if value is None or value is False:
            continue
        if value is not True:
            raise AdapterFieldError(f"{path}.{key}")
        if allowed is not None and key not in allowed:
            raise AdapterFieldError(f"{path}.{key}")
        names.add(key.replace("_", "-"))
    return names


def _ios_address(spec: Any, afi: str, protocol, path: str, *, standard: bool = False):
    if not isinstance(spec, Mapping):
        raise AdapterFieldError(path)
    forms = {key for key in ("address", "any", "host", "object_group") if _set(spec.get(key))}
    if len(forms) != 1 or (_set(spec.get("wildcard_bits")) and forms != {"address"}):
        raise AdapterFieldError(path)
    form = forms.pop()
    if form == "any":
        return ANY
    if form == "host":
        return _field(f"{path}.host", host, afi, spec["host"])
    if form == "object_group":
        return ("object_group", _name(spec["object_group"], f"{path}.object_group"))
    address = spec["address"]
    bits = spec.get("wildcard_bits")
    if afi == "ipv6":
        if _set(bits):
            raise AdapterFieldError(f"{path}.wildcard_bits")
        return _field(f"{path}.address", prefix, afi, address)
    if _set(bits):
        return _field(f"{path}.wildcard_bits", wildcard, address, bits)
    if standard:
        return _field(f"{path}.address", host, afi, address)
    raise AdapterFieldError(f"{path}.wildcard_bits")


def _ios_ports(spec: Any, protocol, path: str):
    if protocol not in PORT_PROTOCOLS:
        raise AdapterFieldError(path)
    spec = _only(spec, path, _OPERATORS)
    if len(spec) != 1:
        raise AdapterFieldError(path)
    (operator, value), = spec.items()
    return _field(f"{path}.{operator}", _ports_from_value, operator, value, protocol, IOS)


def _ports_from_value(operator: str, value: Any, protocol: int, dialect: Dialect):
    if operator == "range":
        if isinstance(value, Mapping):
            low, high = value.get("start"), value.get("end")
        elif isinstance(value, str) and len(value.split()) == 2:
            low, high = value.split()
        else:
            raise EntryError("a range needs a start and an end")
        return port_range(port_value(str(low), protocol, dialect),
                          port_value(str(high), protocol, dialect))
    words = str(value).split() if isinstance(value, (str, int)) else []
    if not words:
        raise EntryError("the port value is empty")
    return operator_value(operator, [port_value(word, protocol, dialect) for word in words])


def _bounded(spec: Any, high: int, path: str):
    spec = _only(spec, path, _OPERATORS)
    if len(spec) != 1:
        raise AdapterFieldError(path)
    (operator, value), = spec.items()
    if operator == "range":
        if not isinstance(value, Mapping):
            raise AdapterFieldError(f"{path}.range")
        return _field(f"{path}.range", lambda: port_range(
            number(value.get("start"), 0, high, "range start"),
            number(value.get("end"), 0, high, "range end")))
    words = value.split() if isinstance(value, str) else [value]
    return _field(f"{path}.{operator}", lambda: operator_value(
        operator, [number(word, 0, high, operator) for word in words]))


def _ios_tos(spec: Any, path: str):
    spec = _only(spec, path, {"service_value", *(name.replace("-", "_") for name in TOS.entries)})
    if len(spec) != 1:
        raise AdapterFieldError(path)
    (key, value), = spec.items()
    if key == "service_value":
        return _field(f"{path}.service_value", number, value, 0, 15, "tos")
    if value is not True:
        raise AdapterFieldError(f"{path}.{key}")
    return TOS.value(key.replace("_", "-"))


def _ios_log(ace: Mapping, entry: dict, path: str) -> None:
    for key in ("log", "log_input"):
        if key not in ace:
            continue
        spec = _only(ace[key], f"{path}.{key}", {"set", "user_cookie"})
        cookie = spec.get("user_cookie")
        if cookie is not None:
            entry[key] = ("cookie", _name(cookie, f"{path}.{key}.user_cookie"))
        elif spec.get("set") is True:
            entry[key] = True
        elif spec:
            raise AdapterFieldError(f"{path}.{key}")


def eos_entries(acl: Mapping, afi: str, path: str = "config[].acls[]") -> tuple[dict, ...]:
    """Canonical entries for one `eos_acls` list, in task order."""
    standard = acl.get("standard") is True
    if standard and afi != "ipv4":
        raise AdapterFieldError(f"{path}.standard")
    aces = acl.get("aces") or []
    if not isinstance(aces, list):
        raise AdapterFieldError(f"{path}.aces")
    return tuple(eos_entry(ace, afi, standard, f"{path}.aces[]") for ace in aces)


def eos_entry(ace: Mapping, afi: str, standard: bool,
              path: str = "config[].acls[].aces[]") -> dict:
    """One `eos_acls` ace as a canonical entry, by the argument's documented meaning.

    A `line` (alias `ace`) is parsed by the grammar the EOS parser uses, so a task
    that writes the rule as text and one that writes it as fields compare equal.
    """
    ace = _only(ace, path, _EOS_ACE_KEYS | {"ace"})
    if "ace" in ace:
        if "line" in ace:
            raise AdapterFieldError(f"{path}.ace")
        ace["line"] = ace.pop("ace")
    entry: dict[str, Any] = {}
    if "sequence" in ace:
        entry["seq"] = _field(f"{path}.sequence", number, ace["sequence"], 1, SEQUENCE_MAX,
                              "sequence")
    rule_keys = set(ace) - {"sequence"}
    if "line" in ace:
        if rule_keys != {"line"} or not isinstance(ace["line"], str):
            raise AdapterFieldError(f"{path}.line")
        parsed = _field(f"{path}.line", parse_rule, ace["line"], EOS, afi,
                        standard=standard)
        return {**entry, **parsed}
    if "remark" in ace:
        if rule_keys != {"remark"}:
            raise AdapterFieldError(f"{path}.remark")
        text = ace["remark"]
        if not isinstance(text, str) or not text.strip():
            raise AdapterFieldError(f"{path}.remark")
        return {**entry, "kind": "remark", "remark": remark_digest(remark_text(text))}
    if "fragment_rules" in ace:
        if rule_keys != {"fragment_rules"}:
            raise AdapterFieldError(f"{path}.fragment_rules")
        return {**entry, "kind": "entry", "fragment_rules": True}
    entry["kind"] = "entry"
    if standard:
        _only(ace, path, _EOS_STANDARD_KEYS)
    entry["action"] = _grant(ace, path)
    if "vlan" in ace:
        entry["vlan"] = _field(f"{path}.vlan", _vlan_text, ace["vlan"])
    if standard:
        entry["src"] = _eos_address(ace.get("source"), afi, f"{path}.source")
        if _set(ace["source"].get("port_protocol")):
            raise _EosOpaqueError(f"{path}.source.port_protocol", "eos_port_protocol_unsupported")
        if "log" in ace:
            entry["log"] = True
        return entry
    _eos_extended(ace, entry, afi, path)
    return entry


def _vlan_text(text: Any):
    if not isinstance(text, str):
        raise EntryError("vlan is not text")
    words = _Words(text)
    value = _vlan_words(words)
    _finish(words)
    return value


def _eos_extended(ace: Mapping, entry: dict, afi: str, path: str) -> None:
    if "protocol" not in ace:
        raise AdapterFieldError(f"{path}.protocol")
    protocol = _field(f"{path}.protocol", protocol_number, ace["protocol"], EOS, afi)
    entry["protocol"] = protocol
    for side, key in (("source", "src"), ("destination", "dst")):
        spec = ace.get(side)
        entry[key] = _eos_address(spec, afi, f"{path}.{side}")
        ports = (spec or {}).get("port_protocol")
        if _set(ports):
            entry[f"{key}_ports"] = _eos_ports(ports, protocol, f"{path}.{side}.port_protocol",
                                               source=side == "source")
    options = ace.get("protocol_options")
    if options is not None:
        _eos_protocol_options(options, entry, afi, protocol, f"{path}.protocol_options")
    if "ttl" in ace:
        entry["ttl"] = _bounded(ace["ttl"], 255, f"{path}.ttl")
    if "hop_limit" in ace:
        if afi != "ipv6":
            raise AdapterFieldError(f"{path}.hop_limit")
        entry["hop_limit"] = _eos_hop_limit(ace["hop_limit"], f"{path}.hop_limit")
    for key in ("fragments", "log", "tracked"):
        if key in ace:
            if ace[key] is not True:
                raise AdapterFieldError(f"{path}.{key}")
            entry[key] = True


def _eos_address(spec: Any, afi: str, path: str):
    if not isinstance(spec, Mapping):
        raise AdapterFieldError(path)
    forms = {key for key in ("address", "any", "host", "subnet_address") if _set(spec.get(key))}
    if len(forms) != 1:
        raise AdapterFieldError(path)
    form = forms.pop()
    if form == "any":
        return ANY
    if form == "host":
        return _field(f"{path}.host", host, afi, spec["host"])
    if form == "subnet_address":
        return _field(f"{path}.subnet_address", prefix, afi, spec["subnet_address"])
    if afi != "ipv4" or not _set(spec.get("wildcard_bits")):
        raise AdapterFieldError(f"{path}.wildcard_bits")
    return _field(f"{path}.wildcard_bits", wildcard, spec["address"], spec["wildcard_bits"])


class _EosOpaqueError(AdapterFieldError):
    """A closed diagnostic code and trusted container path, never an opaque value."""

    def __init__(self, path: str, reason: str) -> None:
        super().__init__(path)
        self.reason = reason
        self.args = (f"field {path} is not verifiable: {reason}",)


def _eos_operator(spec, path, allowed, domain):
    if not isinstance(spec, Mapping):
        raise _EosOpaqueError(path, f"eos_{domain}_container_invalid")
    # Check every key, including keys whose values would be removed by remove_empties.
    if any(key not in allowed for key in spec):
        raise _EosOpaqueError(path, f"eos_{domain}_operator_unsupported")
    if len(spec) != 1:
        raise _EosOpaqueError(path, f"eos_{domain}_operator_count")
    (operator, value), = spec.items()
    if not isinstance(value, str):
        raise _EosOpaqueError(f"{path}.{operator}", f"eos_{domain}_value_not_string")
    return operator, value


def _eos_ports(spec: Any, protocol, path: str, *, source: bool = False):
    if protocol not in PORT_PROTOCOLS:
        raise _EosOpaqueError(path, "eos_port_protocol_unsupported")
    operator, value = _eos_operator(spec, path, _OPERATORS, "port")
    field_path = f"{path}.{operator}"
    # The module renders one flat string. Do not accept nested ranges, line breaks,
    # extra CLI words, or a list longer than the device's ten-port limit.
    if re.fullmatch(r"[A-Za-z0-9_-]+(?: +[A-Za-z0-9_-]+)*", value) is None:
        raise _EosOpaqueError(field_path, "eos_port_value_invalid")
    count = len(value.split())
    if not (1 <= count <= 10 if operator in {"eq", "neq"}
            else count == (2 if operator == "range" else 1)):
        raise _EosOpaqueError(field_path, "eos_port_value_count")
    try:
        if source and value.isdigit():
            numeric = number(value, 0, 65535, "port")
            try:
                rendered = socket.getservbyport(numeric).replace("_", "-")
            except OSError:
                rendered = value
            try:
                mapped = port_value(rendered, protocol, EOS)
            except EntryError:
                raise _EosOpaqueError(field_path, "eos_port_name_unmapped") from None
            if mapped != numeric:
                raise _EosOpaqueError(field_path, "eos_port_name_unmapped")
            value = rendered
        return _ports_from_value(operator, value.replace("_", "-"), protocol, EOS)
    except UncertifiedName:
        raise _EosOpaqueError(field_path, "eos_port_name_unmapped") from None
    except EntryError:
        raise _EosOpaqueError(field_path, "eos_port_value_invalid") from None


def _eos_hop_limit(spec: Any, path: str):
    operator, value = _eos_operator(spec, path, {"eq", "neq", "gt", "lt"}, "hop_limit")
    field_path = f"{path}.{operator}"
    if _DIGITS.fullmatch(value) is None:
        raise _EosOpaqueError(field_path, "eos_hop_limit_value_invalid")
    try:
        return operator_value(operator, [number(value, 0, 255, "hop limit")])
    except EntryError:
        raise _EosOpaqueError(field_path, "eos_hop_limit_value_invalid") from None


def _eos_protocol_options(options: Any, entry: dict, afi: str, protocol, path: str) -> None:
    options = _only(options, path, {"icmp", "icmpv6", "ip", "ipv6", "tcp"})
    for key, detail in options.items():
        detail_path = f"{path}.{key}"
        if key in ("icmp", "icmpv6"):
            if protocol != (1 if afi == "ipv4" else 58) or (key == "icmpv6") != (afi == "ipv6"):
                raise AdapterFieldError(detail_path)
            entry["icmp"] = _eos_icmp(detail, afi, detail_path)
        elif key in ("ip", "ipv6"):
            spec = _only(detail, detail_path, {"nexthop_group"})
            if (key == "ipv6") != (afi == "ipv6") or "nexthop_group" not in spec:
                raise AdapterFieldError(detail_path)
            entry["nexthop_group"] = _name(spec["nexthop_group"], f"{detail_path}.nexthop_group")
        else:
            if protocol != 6:
                raise AdapterFieldError(detail_path)
            spec = _only(detail, detail_path, {"flags"})
            flags = _true_flags(spec.get("flags", {}), TCP_FLAGS | {"established"},
                                f"{detail_path}.flags")
            if "established" in flags:
                entry["established"] = True
                flags.discard("established")
            if flags:
                entry["tcp_flags"] = frozenset(flags)


def _eos_icmp(detail: Any, afi: str, path: str):
    if not isinstance(detail, Mapping):
        raise AdapterFieldError(path)
    numbers = {key: detail.get(key) for key in ("message_type", "message_num", "message_code")
               if detail.get(key) is not None}
    names = _true_flags({key: value for key, value in detail.items() if key not in numbers},
                        None, path)
    if names and numbers:
        raise AdapterFieldError(path)
    if names:
        if len(names) != 1:
            raise AdapterFieldError(path)
        name = names.pop()
        if afi == "ipv4":
            name = EOS_ICMP4_ARGSPEC_WORDS.get(name, name)
        return _field(path, EOS.icmp[afi].value, name)
    kinds = {numbers[key] for key in ("message_type", "message_num") if key in numbers}
    if len(kinds) != 1:
        raise AdapterFieldError(path)
    icmp_type = _field(f"{path}.message_type", number, kinds.pop(), 0, 255, "icmp type")
    code = numbers.get("message_code")
    if code is not None:
        code = _field(f"{path}.message_code", number, code, 0, 255, "icmp code")
    return (icmp_type, code)


def sorted_entries(entries, where: str) -> tuple[dict, ...]:
    """Entries sorted by sequence number, refusing a repeated number."""
    seen: set[int] = set()
    for entry in entries:
        if entry["seq"] in seen:
            raise EntryError(f"{where}: duplicate sequence number {entry['seq']}")
        seen.add(entry["seq"])
    return tuple(sorted(entries, key=lambda entry: entry["seq"]))


from ansible_collections.converg.verify.plugins.plugin_utils import contract as c
from ansible_collections.converg.verify.plugins.plugin_utils import engine
from ansible_collections.converg.verify.plugins.plugin_utils.adapting import (
    UnclaimedReasons,
    _argspec_alias_paths,
    coverage_paths,
)
from ansible_collections.converg.verify.plugins.plugin_utils.categories.acl import (
    CATEGORY,
    json_value,
    key_domain,
)


def _written_ace_value(ace, base, path):
    """A false flag inside an ACE is unset in both vendor grammars."""
    value = ace
    for key, index in re.findall(r"([A-Za-z_][A-Za-z0-9_]*)|\[(\d+)\]", path[len(base) + 1:]):
        if key:
            if not isinstance(value, Mapping):
                return False
            if key == "line" and "line" not in value and "ace" in value:
                key = "ace"
            if key not in value:
                return False
            value = value[key]
        else:
            if not isinstance(value, (list, tuple)) or int(index) >= len(value):
                return False
            value = value[int(index)]
    return _set(value)


class AclsAdapter:
    """Claim canonical structured entries and report text-only entries as gaps."""

    states = frozenset({"merged", "replaced"})
    category = CATEGORY

    proof = True
    proof_entry_pattern = r'config\[\d+\]\.acls\[\d+\]'
    proof_state_paths = frozenset({'state'})

    def __init__(self, vendor):
        self.vendor = vendor
        self.platform = "cisco.ios.ios" if vendor == "ios" else "arista.eos.eos"
        self.action = f"{'cisco' if vendor == 'ios' else 'arista'}.{vendor}.{vendor}_acls"
        self.argspec_module = f"ansible_collections.{'cisco' if vendor == 'ios' else 'arista'}.{vendor}.plugins.module_utils.network.{vendor}.argspec.acls.acls"
        self.argspec_class = "AclsArgs"

    state_reasons = MappingProxyType({
        "deleted": "List and entry removal need absence claims; they land with the ACL absence pass.",
        "overridden": "Override removes every unnamed list; proving that needs absence claims.",
    })

    @property
    def claimed_fields(self):
        return CLAIMED_FIELDS[self.vendor]

    def extract(self, args, written=None):
        from ansible_collections.converg.verify.plugins.plugin_utils.bindings import acl_fields as f

        ignored = _argspec_alias_paths(self.argspec_module, self.argspec_class)
        shape, leaf_paths = coverage_paths(args, ignored, written)
        shape, leaf_paths = list(shape), list(leaf_paths)
        result = {"state": args.get("state"), "shape": shape, "leaf_paths": leaf_paths,
                  "lists": [], "invalid": [], "unclaimed": {}}
        config = args.get("config") or []
        if not isinstance(config, list):
            result["invalid"].append("config")
            return result
        for i, group in enumerate(config):
            prefix = f"config[{i}]"
            if not isinstance(group, Mapping) or group.get("afi") not in f.AFIS or not isinstance(group.get("acls", []), list):
                result["invalid"].append(prefix)
                continue
            for j, source in enumerate(group.get("acls", [])):
                path = f"{prefix}.acls[{j}]"
                try:
                    if not isinstance(source, Mapping) or not key_domain(source.get("name")) or " " in source["name"]:
                        raise AdapterFieldError(path + ".name")
                    afi = group["afi"]
                    if self.vendor == "eos" and source.get("standard") is not None and (
                            type(source["standard"]) is not bool or afi == "ipv6" and source["standard"]):
                        raise AdapterFieldError(path + ".standard")
                    kind = (f.ios_list_type(source, afi, path) if self.vendor == "ios"
                            else ("standard" if source.get("standard") is True else "extended") if afi == "ipv4" else None)
                    item = {"name": source["name"], "afi": afi, "type": kind, "entries": []}
                    aces = source.get("aces") or []
                    if not isinstance(aces, list):
                        raise AdapterFieldError(path + ".aces")
                    withheld, positions = [], {}
                    for k, ace in enumerate(aces):
                        at = f"{path}.aces[{k}]"
                        if self.vendor == "eos" and isinstance(ace, Mapping) and ace.get("ace") is not None:
                            # The documented alias has one coverage spelling even without
                            # the vendor collection importable in the controller process.
                            leaf_paths[:] = [leaf for leaf in leaf_paths if leaf != at + ".ace"]
                            shape[:] = [leaf for leaf in shape if leaf != "config[].acls[].aces[].ace"]
                            if at + ".line" not in leaf_paths:
                                leaf_paths.append(at + ".line")
                            if "config[].acls[].aces[].line" not in shape:
                                shape.append("config[].acls[].aces[].line")
                        try:
                            entry = (f.ios_entry(ace, afi, kind, at) if self.vendor == "ios"
                                     else f.eos_entry(ace, afi, kind == "standard", at))
                        except AdapterFieldError as error:
                            if self.vendor != "eos" or error.field != at + ".line":
                                raise
                            withheld.append(at)
                            continue
                        positions[at] = len(item["entries"])
                        item["entries"].append(f.json_value(entry))
                        for leaf in leaf_paths:
                            if leaf.startswith(at + ".") and not _written_ace_value(ace, at, leaf):
                                result["unclaimed"][leaf] = "no_admission_for_leaf"
                    if withheld:
                        # Exact equality cannot discard an unparsed member of the intended list.
                        if result["state"] == "replaced":
                            item.pop("entries")
                        for leaf in leaf_paths:
                            if any(leaf.startswith(at + ".") for at in withheld) or result["state"] == "replaced" and leaf.startswith(path + ".aces["):
                                result["unclaimed"][leaf] = "unparsed_line_argument"
                    if (not aces or withheld and not item.get("entries")) and result["state"] != "replaced":
                        item.pop("entries")
                    item["location"] = path
                    item["positions"] = positions if "entries" in item else {}
                    result["lists"].append(item)
                except (AdapterFieldError, ValueError, TypeError) as error:
                    result["invalid"].append(error.field if isinstance(error, AdapterFieldError) else path)
                    if isinstance(error, _EosOpaqueError):
                        result.setdefault("refusals", {})[error.field] = error.reason
        locations = {item["location"].split(".acls[")[0] for item in result["lists"]}
        for path in leaf_paths:
            if not result["invalid"] and path.endswith(".afi") and path[:-4] not in locations:
                result["unclaimed"][path] = "no_subject_in_scope"
        result["proof"] = self._proof(result)
        return result

    def _proof(self, fields):
        from ansible_collections.converg.verify.plugins.plugin_utils.proof import (
            CAPTURE_PROOF_VERSION,
        )
        entries = []
        for item in fields["lists"]:
            implicit = ([{"attribute": "entries", "component": {"exact": True}, "rule": "acl_replaced_sequence"}]
                        if fields["state"] == "replaced" and "entries" in item else [])
            entries.append({"entry": item["location"], "category": "acl", "key": item["name"],
                            "cell": {"afi": item["afi"]}, "implicit": implicit})
        leaves = []
        for path in fields["leaf_paths"]:
            gap = fields["unclaimed"].get(path)
            if path == "state":
                leaves.append({"path": path, "role": "state"})
            elif gap or not self._claims_path(path):
                reason = gap or "no_admission_for_leaf"
                rule = {"unparsed_line_argument": "acl_unparsed_line", "no_subject_in_scope": "entry_without_effect",
                        "no_admission_for_leaf": "acl_unused_field"}[reason]
                leaves.append({"path": path, "no_claim": reason, "rule": rule})
            else:
                leaves.append({"path": path, "role": self.proof_source_role(path)})
        return {"version": CAPTURE_PROOF_VERSION, "entries": entries, "leaves": leaves}

    def proof_implicit_holds(self, rule, record, expression):
        return (rule == "acl_replaced_sequence" and expression["category"] == "acl" and expression["state"] == "replaced"
                and record["attribute"] == "entries" and record["component"] == {"exact": True})

    def proof_no_claim_holds(self, rule, path, context=None):
        if context is None or context.fields is None:
            return False
        reason = context.fields["unclaimed"].get(path)
        if rule == "acl_unused_field":
            return reason == "no_admission_for_leaf" or (
                reason is None and not self._claims_path(path))
        return ((rule == "acl_unparsed_line" and reason == "unparsed_line_argument")
                or (rule == "entry_without_effect" and reason == "no_subject_in_scope"))

    def _claims_path(self, path):
        from ansible_collections.converg.verify.plugins.plugin_utils.classify import _opaque_claims

        generic = re.sub(r"\[\d+\]", "[]", path)
        if generic in self.claimed_fields:
            return True
        containers = [field for field in self.claimed_fields if generic.startswith((field + ".", field + "["))]
        return bool(containers and _opaque_claims(self, containers))

    def revoked_proof_rule(self, path):
        # A vendor can close a formerly opaque dictionary between capture and planning.
        return "acl_unused_field" if not self._claims_path(path) else None

    def proof_source_role(self, path):
        return "sources" if path != "state" and self._claims_path(path) else None

    def proof_source_links(self, path, fields):
        links = []
        for item in fields["lists"]:
            base = item["location"]
            if path == base.split(".acls[")[0] + ".afi" or path == base + ".name":
                links.extend((base, field, None) for field in ("present", "type"))
            elif path in {base + ".acl_type", base + ".standard"}:
                links.append((base, "type", None))
            else:
                picked = re.match(r"(config\[\d+\]\.acls\[\d+\]\.aces\[\d+\])\.", path)
                if picked and picked[1] in item["positions"]:
                    links.append((base, "entries", {"position": item["positions"][picked[1]]}))
        return links

    def invalid_fields(self, fields):
        refusals = fields.get("refusals", {})
        invalid = tuple(f"{path} ({refusals[path]})" if path in refusals else path
                        for path in fields.get("invalid", ()))
        return invalid + tuple(fields.get("alias_conflicts", ()))

    def supports(self, fields):
        return fields.get("state") in self.states and not self.invalid_fields(fields)

    def unclaimed_reasons(self, fields):
        return UnclaimedReasons(None, fields.get("unclaimed", {}))

    def subject_keys(self, device, fields):
        return tuple(c.SubjectKey(device, c.Cell.from_dict({"afi": item["afi"]}), item["name"])
                     for item in fields.get("lists", ()))

    def to_assertions(self, device, fields, binding):
        if not self.supports(fields):
            raise AdapterFieldError("config")
        result = []
        for item, subject in zip(fields["lists"], self.subject_keys(device, fields)):
            values = {"present": True, "type": item["type"]}
            if "entries" in item:
                values["entries"] = item["entries"]
            result.append(engine.assert_named(CATEGORY, binding, subject, values, fields["state"]))
        return result

    to_intent = to_assertions


# Structured leaves handled by the canonical task grammar. Text-only EOS entries
# are accounted for by unclaimed_reasons before coverage is marked verified.
CLAIMED_FIELDS = {
    "ios": (
        'state',
        'config[].acls[].aces[].destination.address',
        'config[].acls[].aces[].destination.any',
        'config[].acls[].aces[].destination.host',
        'config[].acls[].aces[].destination.object_group',
        'config[].acls[].aces[].destination.port_protocol.eq',
        'config[].acls[].aces[].destination.port_protocol.gt',
        'config[].acls[].aces[].destination.port_protocol.lt',
        'config[].acls[].aces[].destination.port_protocol.neq',
        'config[].acls[].aces[].destination.port_protocol.range.end',
        'config[].acls[].aces[].destination.port_protocol.range.start',
        'config[].acls[].aces[].destination.wildcard_bits',
        'config[].acls[].aces[].dscp',
        'config[].acls[].aces[].evaluate',
        'config[].acls[].aces[].enable_fragments',
        'config[].acls[].aces[].grant',
        'config[].acls[].aces[].log.set',
        'config[].acls[].aces[].log.user_cookie',
        'config[].acls[].aces[].log_input.set',
        'config[].acls[].aces[].log_input.user_cookie',
        'config[].acls[].aces[].option.add_ext',
        'config[].acls[].aces[].option.any_options',
        'config[].acls[].aces[].option.com_security',
        'config[].acls[].aces[].option.dps',
        'config[].acls[].aces[].option.encode',
        'config[].acls[].aces[].option.eool',
        'config[].acls[].aces[].option.ext_ip',
        'config[].acls[].aces[].option.ext_security',
        'config[].acls[].aces[].option.finn',
        'config[].acls[].aces[].option.imitd',
        'config[].acls[].aces[].option.lsr',
        'config[].acls[].aces[].option.mtup',
        'config[].acls[].aces[].option.mtur',
        'config[].acls[].aces[].option.no_op',
        'config[].acls[].aces[].option.nsapa',
        'config[].acls[].aces[].option.record_route',
        'config[].acls[].aces[].option.router_alert',
        'config[].acls[].aces[].option.sdb',
        'config[].acls[].aces[].option.security',
        'config[].acls[].aces[].option.ssr',
        'config[].acls[].aces[].option.stream_id',
        'config[].acls[].aces[].option.timestamp',
        'config[].acls[].aces[].option.traceroute',
        'config[].acls[].aces[].option.ump',
        'config[].acls[].aces[].option.visa',
        'config[].acls[].aces[].option.zsu',
        'config[].acls[].aces[].precedence',
        'config[].acls[].aces[].protocol',
        'config[].acls[].aces[].protocol_options.ahp',
        'config[].acls[].aces[].protocol_options.eigrp',
        'config[].acls[].aces[].protocol_options.esp',
        'config[].acls[].aces[].protocol_options.gre',
        'config[].acls[].aces[].protocol_options.hbh',
        'config[].acls[].aces[].protocol_options.icmp.administratively_prohibited',
        'config[].acls[].aces[].protocol_options.icmp.alternate_address',
        'config[].acls[].aces[].protocol_options.icmp.conversion_error',
        'config[].acls[].aces[].protocol_options.icmp.dod_host_prohibited',
        'config[].acls[].aces[].protocol_options.icmp.dod_net_prohibited',
        'config[].acls[].aces[].protocol_options.icmp.echo',
        'config[].acls[].aces[].protocol_options.icmp.echo_reply',
        'config[].acls[].aces[].protocol_options.icmp.general_parameter_problem',
        'config[].acls[].aces[].protocol_options.icmp.host_isolated',
        'config[].acls[].aces[].protocol_options.icmp.host_precedence_unreachable',
        'config[].acls[].aces[].protocol_options.icmp.host_redirect',
        'config[].acls[].aces[].protocol_options.icmp.host_tos_redirect',
        'config[].acls[].aces[].protocol_options.icmp.host_tos_unreachable',
        'config[].acls[].aces[].protocol_options.icmp.host_unknown',
        'config[].acls[].aces[].protocol_options.icmp.host_unreachable',
        'config[].acls[].aces[].protocol_options.icmp.information_reply',
        'config[].acls[].aces[].protocol_options.icmp.information_request',
        'config[].acls[].aces[].protocol_options.icmp.mask_reply',
        'config[].acls[].aces[].protocol_options.icmp.mask_request',
        'config[].acls[].aces[].protocol_options.icmp.mobile_redirect',
        'config[].acls[].aces[].protocol_options.icmp.net_redirect',
        'config[].acls[].aces[].protocol_options.icmp.net_tos_redirect',
        'config[].acls[].aces[].protocol_options.icmp.net_tos_unreachable',
        'config[].acls[].aces[].protocol_options.icmp.net_unreachable',
        'config[].acls[].aces[].protocol_options.icmp.network_unknown',
        'config[].acls[].aces[].protocol_options.icmp.no_room_for_option',
        'config[].acls[].aces[].protocol_options.icmp.option_missing',
        'config[].acls[].aces[].protocol_options.icmp.packet_too_big',
        'config[].acls[].aces[].protocol_options.icmp.parameter_problem',
        'config[].acls[].aces[].protocol_options.icmp.port_unreachable',
        'config[].acls[].aces[].protocol_options.icmp.precedence_unreachable',
        'config[].acls[].aces[].protocol_options.icmp.protocol_unreachable',
        'config[].acls[].aces[].protocol_options.icmp.reassembly_timeout',
        'config[].acls[].aces[].protocol_options.icmp.redirect',
        'config[].acls[].aces[].protocol_options.icmp.router_advertisement',
        'config[].acls[].aces[].protocol_options.icmp.router_solicitation',
        'config[].acls[].aces[].protocol_options.icmp.source_quench',
        'config[].acls[].aces[].protocol_options.icmp.source_route_failed',
        'config[].acls[].aces[].protocol_options.icmp.time_exceeded',
        'config[].acls[].aces[].protocol_options.icmp.timestamp_reply',
        'config[].acls[].aces[].protocol_options.icmp.timestamp_request',
        'config[].acls[].aces[].protocol_options.icmp.traceroute',
        'config[].acls[].aces[].protocol_options.icmp.ttl_exceeded',
        'config[].acls[].aces[].protocol_options.icmp.unreachable',
        'config[].acls[].aces[].protocol_options.igmp.dvmrp',
        'config[].acls[].aces[].protocol_options.igmp.host_query',
        'config[].acls[].aces[].protocol_options.igmp.host_report',
        'config[].acls[].aces[].protocol_options.igmp.mtrace_resp',
        'config[].acls[].aces[].protocol_options.igmp.mtrace_route',
        'config[].acls[].aces[].protocol_options.igmp.pim',
        'config[].acls[].aces[].protocol_options.igmp.trace',
        'config[].acls[].aces[].protocol_options.igmp.v1host_report',
        'config[].acls[].aces[].protocol_options.igmp.v2host_report',
        'config[].acls[].aces[].protocol_options.igmp.v2leave_group',
        'config[].acls[].aces[].protocol_options.igmp.v3host_report',
        'config[].acls[].aces[].protocol_options.ip',
        'config[].acls[].aces[].protocol_options.ipinip',
        'config[].acls[].aces[].protocol_options.ipv6',
        'config[].acls[].aces[].protocol_options.nos',
        'config[].acls[].aces[].protocol_options.ospf',
        'config[].acls[].aces[].protocol_options.pcp',
        'config[].acls[].aces[].protocol_options.pim',
        'config[].acls[].aces[].protocol_options.protocol_number',
        'config[].acls[].aces[].protocol_options.sctp',
        'config[].acls[].aces[].protocol_options.tcp.ack',
        'config[].acls[].aces[].protocol_options.tcp.established',
        'config[].acls[].aces[].protocol_options.tcp.fin',
        'config[].acls[].aces[].protocol_options.tcp.psh',
        'config[].acls[].aces[].protocol_options.tcp.rst',
        'config[].acls[].aces[].protocol_options.tcp.syn',
        'config[].acls[].aces[].protocol_options.tcp.urg',
        'config[].acls[].aces[].protocol_options.udp',
        'config[].acls[].aces[].remarks[]',
        'config[].acls[].aces[].sequence',
        'config[].acls[].aces[].source.address',
        'config[].acls[].aces[].source.any',
        'config[].acls[].aces[].source.host',
        'config[].acls[].aces[].source.object_group',
        'config[].acls[].aces[].source.port_protocol.eq',
        'config[].acls[].aces[].source.port_protocol.gt',
        'config[].acls[].aces[].source.port_protocol.lt',
        'config[].acls[].aces[].source.port_protocol.neq',
        'config[].acls[].aces[].source.port_protocol.range.end',
        'config[].acls[].aces[].source.port_protocol.range.start',
        'config[].acls[].aces[].source.wildcard_bits',
        'config[].acls[].aces[].time_range',
        'config[].acls[].aces[].tos.max_reliability',
        'config[].acls[].aces[].tos.max_throughput',
        'config[].acls[].aces[].tos.min_delay',
        'config[].acls[].aces[].tos.min_monetary_cost',
        'config[].acls[].aces[].tos.normal',
        'config[].acls[].aces[].tos.service_value',
        'config[].acls[].aces[].ttl.eq',
        'config[].acls[].aces[].ttl.gt',
        'config[].acls[].aces[].ttl.lt',
        'config[].acls[].aces[].ttl.neq',
        'config[].acls[].aces[].ttl.range.end',
        'config[].acls[].aces[].ttl.range.start',
        'config[].acls[].acl_type',
        'config[].acls[].name',
        'config[].afi',
    ),
    "eos": (
        'config[].acls[].aces[].source.port_protocol',
        'config[].acls[].aces[].destination.port_protocol',
        'config[].acls[].aces[].hop_limit',
        'state',
        'config[].acls[].aces[].destination.address',
        'config[].acls[].aces[].destination.any',
        'config[].acls[].aces[].destination.host',
        'config[].acls[].aces[].destination.subnet_address',
        'config[].acls[].aces[].destination.wildcard_bits',
        'config[].acls[].aces[].fragment_rules',
        'config[].acls[].aces[].fragments',
        'config[].acls[].aces[].grant',
        'config[].acls[].aces[].line',
        'config[].acls[].aces[].log',
        'config[].acls[].aces[].protocol',
        'config[].acls[].aces[].protocol_options.icmp.administratively_prohibited',
        'config[].acls[].aces[].protocol_options.icmp.alternate_address',
        'config[].acls[].aces[].protocol_options.icmp.conversion_error',
        'config[].acls[].aces[].protocol_options.icmp.dod_host_prohibited',
        'config[].acls[].aces[].protocol_options.icmp.dod_net_prohibited',
        'config[].acls[].aces[].protocol_options.icmp.echo',
        'config[].acls[].aces[].protocol_options.icmp.echo_reply',
        'config[].acls[].aces[].protocol_options.icmp.general_parameter_problem',
        'config[].acls[].aces[].protocol_options.icmp.host_isolated',
        'config[].acls[].aces[].protocol_options.icmp.host_precedence_unreachable',
        'config[].acls[].aces[].protocol_options.icmp.host_redirect',
        'config[].acls[].aces[].protocol_options.icmp.host_tos_redirect',
        'config[].acls[].aces[].protocol_options.icmp.host_tos_unreachable',
        'config[].acls[].aces[].protocol_options.icmp.host_unknown',
        'config[].acls[].aces[].protocol_options.icmp.host_unreachable',
        'config[].acls[].aces[].protocol_options.icmp.information_reply',
        'config[].acls[].aces[].protocol_options.icmp.information_request',
        'config[].acls[].aces[].protocol_options.icmp.mask_reply',
        'config[].acls[].aces[].protocol_options.icmp.mask_request',
        'config[].acls[].aces[].protocol_options.icmp.message_code',
        'config[].acls[].aces[].protocol_options.icmp.message_num',
        'config[].acls[].aces[].protocol_options.icmp.message_type',
        'config[].acls[].aces[].protocol_options.icmp.mobile_redirect',
        'config[].acls[].aces[].protocol_options.icmp.net_redirect',
        'config[].acls[].aces[].protocol_options.icmp.net_tos_redirect',
        'config[].acls[].aces[].protocol_options.icmp.net_tos_unreachable',
        'config[].acls[].aces[].protocol_options.icmp.net_unreachable',
        'config[].acls[].aces[].protocol_options.icmp.network_unknown',
        'config[].acls[].aces[].protocol_options.icmp.no_room_for_option',
        'config[].acls[].aces[].protocol_options.icmp.option_missing',
        'config[].acls[].aces[].protocol_options.icmp.packet_too_big',
        'config[].acls[].aces[].protocol_options.icmp.parameter_problem',
        'config[].acls[].aces[].protocol_options.icmp.port_unreachable',
        'config[].acls[].aces[].protocol_options.icmp.precedence_unreachable',
        'config[].acls[].aces[].protocol_options.icmp.protocol_unreachable',
        'config[].acls[].aces[].protocol_options.icmp.reassembly_timeout',
        'config[].acls[].aces[].protocol_options.icmp.redirect',
        'config[].acls[].aces[].protocol_options.icmp.router_advertisement',
        'config[].acls[].aces[].protocol_options.icmp.router_solicitation',
        'config[].acls[].aces[].protocol_options.icmp.source_quench',
        'config[].acls[].aces[].protocol_options.icmp.source_route_failed',
        'config[].acls[].aces[].protocol_options.icmp.time_exceeded',
        'config[].acls[].aces[].protocol_options.icmp.timestamp_reply',
        'config[].acls[].aces[].protocol_options.icmp.timestamp_request',
        'config[].acls[].aces[].protocol_options.icmp.traceroute',
        'config[].acls[].aces[].protocol_options.icmp.ttl_exceeded',
        'config[].acls[].aces[].protocol_options.icmp.unreachable',
        'config[].acls[].aces[].protocol_options.icmpv6.address_unreachable',
        'config[].acls[].aces[].protocol_options.icmpv6.beyond_scope',
        'config[].acls[].aces[].protocol_options.icmpv6.echo_reply',
        'config[].acls[].aces[].protocol_options.icmpv6.echo_request',
        'config[].acls[].aces[].protocol_options.icmpv6.erroneous_header',
        'config[].acls[].aces[].protocol_options.icmpv6.fragment_reassembly_exceeded',
        'config[].acls[].aces[].protocol_options.icmpv6.hop_limit_exceeded',
        'config[].acls[].aces[].protocol_options.icmpv6.neighbor_advertisement',
        'config[].acls[].aces[].protocol_options.icmpv6.neighbor_solicitation',
        'config[].acls[].aces[].protocol_options.icmpv6.no_admin',
        'config[].acls[].aces[].protocol_options.icmpv6.no_route',
        'config[].acls[].aces[].protocol_options.icmpv6.packet_too_big',
        'config[].acls[].aces[].protocol_options.icmpv6.parameter_problem',
        'config[].acls[].aces[].protocol_options.icmpv6.port_unreachable',
        'config[].acls[].aces[].protocol_options.icmpv6.redirect_message',
        'config[].acls[].aces[].protocol_options.icmpv6.reject_route',
        'config[].acls[].aces[].protocol_options.icmpv6.router_advertisement',
        'config[].acls[].aces[].protocol_options.icmpv6.router_solicitation',
        'config[].acls[].aces[].protocol_options.icmpv6.source_address_failed',
        'config[].acls[].aces[].protocol_options.icmpv6.source_routing_error',
        'config[].acls[].aces[].protocol_options.icmpv6.time_exceeded',
        'config[].acls[].aces[].protocol_options.icmpv6.unreachable',
        'config[].acls[].aces[].protocol_options.icmpv6.unrecognized_ipv6_option',
        'config[].acls[].aces[].protocol_options.icmpv6.unrecognized_next_header',
        'config[].acls[].aces[].protocol_options.ip.nexthop_group',
        'config[].acls[].aces[].protocol_options.ipv6.nexthop_group',
        'config[].acls[].aces[].protocol_options.tcp.flags.ack',
        'config[].acls[].aces[].protocol_options.tcp.flags.established',
        'config[].acls[].aces[].protocol_options.tcp.flags.fin',
        'config[].acls[].aces[].protocol_options.tcp.flags.psh',
        'config[].acls[].aces[].protocol_options.tcp.flags.rst',
        'config[].acls[].aces[].protocol_options.tcp.flags.syn',
        'config[].acls[].aces[].protocol_options.tcp.flags.urg',
        'config[].acls[].aces[].remark',
        'config[].acls[].aces[].sequence',
        'config[].acls[].aces[].source.address',
        'config[].acls[].aces[].source.any',
        'config[].acls[].aces[].source.host',
        'config[].acls[].aces[].source.subnet_address',
        'config[].acls[].aces[].source.wildcard_bits',
        'config[].acls[].aces[].tracked',
        'config[].acls[].aces[].ttl.eq',
        'config[].acls[].aces[].ttl.gt',
        'config[].acls[].aces[].ttl.lt',
        'config[].acls[].aces[].ttl.neq',
        'config[].acls[].aces[].vlan',
        'config[].acls[].name',
        'config[].acls[].standard',
        'config[].afi',
    ),
}
