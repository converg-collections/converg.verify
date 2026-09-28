# SPDX-License-Identifier: GPL-3.0-or-later
"""ACL read parsers for IOS-XE. Nothing here is registered yet.

Certified by real captures on ios-01 (c8000v, IOS XE 17.06.05), byte for byte:
`CERTIFIED` names, per read, the captures each parser reads in full (see
tests/unit/fixtures/CAPTURE-NOTES.md). Published samples (Genie golden outputs, Cisco
documentation, the cisco.ios unit test inputs) cover the forms the lab cannot produce.

- `show ip access-lists` (`acl.ipv4_list`)
- `show ipv6 access-list` (`acl.ipv6_list`)
- `show access-lists` (`acl.mac_list`): MAC lists print only here
- `show running-config | section access-list` (`acl.config`): remarks and the lists the
  configuration holds, joined to the list read by `join_config`. A configuration read,
  admitted once configuration reads exist.
- attachments: the consumer `attachments_from_blocks` of the shared block read
  `platform.interfaces`

List kinds. Every kind is keyed and bounded by its header:

| Header | Record |
| --- | --- |
| `Standard IP` / `Extended IP` / `IPv6` access list | `kind="ip"`, key the name |
| `Role-based IP` / `IPv6 Role-based` access list | `kind="role_based"`, key `role NAME` |
| `Reflexive IP` / `Reflexive IPv6` access list | `kind="reflexive"`, key `reflexive NAME` |
| `Extended MAC access list` (`acl.mac_list` only) | `kind="mac"`, key `mac NAME` |
| `FQDN IP` / `IPv6 FQDN` access list | folded into the IP list of the same name |

The list type comes from the header word, never from the number (17.06 prints 1300 as
standard and 2000 as extended). A reflexive list's entries are sessions, not
configuration: the record carries `entry_count` and its entries are an unreadable part
with reason `session_state`. An FQDN block folds into the IP list of the same name as
`resolved_entries` when that list carries `fqdn` entries; otherwise the fold fails
closed for that name. 17.06 on c8000v refuses an `fqdn` entry without an object group
(P-I10r), so no lab capture shows an FQDN block; the fold is unexercised there.

Structural breaks refuse the whole read: text before the first header, a line that
reads like a header of an unknown kind, a repeated list key, a repeated sequence number
in one list. A line the grammar cannot read, or a name outside its table, is an
unreadable part of that list; until ACL reads carry unreadable parts,
`settle_parts` refuses the read and names every part.

Hit counters are stripped from the rule and kept in `hits`; the time-range state is
stripped and kept in `time_range_state`. Neither claims anything. `raw` keeps each
rule's printed text by sequence, for the finding detail. Interface names stay as the
device printed them; canonicalization happens at decode.
"""
from __future__ import annotations

import re
from collections.abc import Mapping

from ansible_collections.converg.verify.plugins.plugin_utils.bindings import acl_fields as f
from ansible_collections.converg.verify.plugins.plugin_utils.packs import interface_blocks
from ansible_collections.converg.verify.plugins.plugin_utils.packs.base import PackError
from ansible_collections.converg.verify.plugins.plugin_utils.packs.ios import PLATFORM

_V4_WHERE = f"{PLATFORM.pack_name} {f.IPV4_LIST}"
_V6_WHERE = f"{PLATFORM.pack_name} {f.IPV6_LIST}"
_MAC_WHERE = f"{PLATFORM.pack_name} {f.MAC_LIST}"
_CONFIG_WHERE = f"{PLATFORM.pack_name} {f.CONFIG}"
_ATTACH_WHERE = f"{PLATFORM.pack_name} {interface_blocks.PLATFORM_INTERFACES} acl_attachment"

_FQDN = "fqdn"
_NOTE = r"(?: \((?P<note>[^)]*)\))?"
_NAME = r"(?P<name>\S+)"
_V4_HEADERS = (
    (f.KIND_IP, re.compile(r"(?P<type>Standard|Extended) IP access list " + _NAME + _NOTE)),
    (_FQDN, re.compile(r"FQDN IP access list " + _NAME + _NOTE)),
    (f.KIND_ROLE_BASED, re.compile(r"Role-based IP access list " + _NAME + _NOTE)),
    (f.KIND_REFLEXIVE, re.compile(r"Reflexive IP access list " + _NAME + _NOTE)),
)
_MAC_HEADER = (f.KIND_MAC, re.compile(r"Extended MAC access list " + _NAME + _NOTE))
_V6_HEADERS = (
    (f.KIND_IP, re.compile(r"IPv6 access list " + _NAME + _NOTE)),
    (_FQDN, re.compile(r"IPv6 FQDN access list " + _NAME + _NOTE)),
    (f.KIND_ROLE_BASED, re.compile(r"IPv6 Role-based access list " + _NAME + _NOTE)),
    (f.KIND_REFLEXIVE, re.compile(r"Reflexive IPv6 access list " + _NAME + _NOTE)),
)
_V4_ENTRY = re.compile(r"(?P<seq>[0-9]+) (?P<rule>.+?)(?: \((?P<hits>[0-9]+) match(?:es)?\))?")
_V6_ENTRY = re.compile(
    r"(?P<rule>.+?)(?: \((?P<hits>[0-9]+) match(?:es)?\))? sequence (?P<seq>[0-9]+)")
_MAC_ENTRY = re.compile(r"(?:(?P<seq>[0-9]+) )?(?P<rule>(?:permit|deny)\s.*)")
_SESSION = re.compile(r"(?:permit|deny)\s.*")
# A line that reads like a list header of a kind this parser does not know. Taking it as
# a line of the list above would hide the list it opens, so it refuses the whole read.
_HEADER_LIKE = re.compile(r"(?![0-9]|permit\s|deny\s|Dynamic\s|evaluate\s).*\baccess list\b.*")

# What makes an unreadable part readable. Uncertified names name their own capture.
_CLOSES_LINE = {"ipv4": "a capture of this rule form on ios-01",
                "ipv6": "a capture of this rule form on ios-01"}
_CLOSES_FOLD = ("an FQDN list capture on a platform that accepts FQDN entries (c8000v "
                "17.06 refuses them, P-I10r)")
_CLOSES_SESSION = "nothing: reflexive entries are sessions, not configuration"

# The real captures each parser reads in full, byte for byte (see CAPTURE-NOTES.md).
CERTIFIED = {
    f.IPV4_LIST: "P-I6, P-I8b, P-I9, P-I10r, N-I1, N-I2, N-I7, M1a, M1b, M5 on ios-01 "
                 "17.06.05",
    f.IPV6_LIST: "P-I8b, P-I10r on ios-01 17.06.05",
    f.MAC_LIST: "P-I10r on ios-01 17.06.05",
    f.CONFIG: "P-I8b, P-I10r on ios-01 17.06.05",
    interface_blocks.PLATFORM_INTERFACES: "P-I9, N-I6, M6a, M6b on ios-01 17.06.05",
}

_SLOT = re.compile(r"(?P<family>ip access-group|ipv6 traffic-filter) (?P<acl>\S+) (?P<dir>in|out)")
_FAMILY = {"ip access-group": "ipv4", "ipv6 traffic-filter": "ipv6"}


def parse_ipv4_lists(raw: str) -> Mapping[str, dict]:
    """Parse `show ip access-lists` into list records keyed by subject key."""
    return _lists(raw, "ipv4", _V4_HEADERS, _V4_ENTRY, _V4_WHERE)


def parse_ipv6_lists(raw: str) -> Mapping[str, dict]:
    """Parse `show ipv6 access-list` into list records keyed by subject key.

    The sequence number is printed at the end of each rule, after any counter.
    """
    return _lists(raw, "ipv6", _V6_HEADERS, _V6_ENTRY, _V6_WHERE)


def parse_mac_lists(raw: str) -> Mapping[str, dict]:
    """Parse `show access-lists` into the MAC list records, keyed `mac NAME`.

    The read also prints every IP and IPv6 list; their headers bound the blocks, and their
    content is read by `acl.ipv4_list` and `acl.ipv6_list`, not here.
    """
    parts: list[dict] = []
    records: dict[str, dict] = {}
    headers = (*_V4_HEADERS, *_V6_HEADERS, _MAC_HEADER)
    for kind, header, _text, lines in _blocks(raw, headers, _MAC_WHERE):
        if kind != f.KIND_MAC:
            continue
        name = header.group("name")
        note = header.group("note")
        if note is not None and note not in f.GENERATED_ANNOTATIONS:
            raise PackError(f"{_MAC_WHERE}: list {name} has an unknown annotation ({note})")
        key = _key(kind, name, _MAC_WHERE)
        if key in records:
            raise PackError(f"{_MAC_WHERE}: duplicate list name {key}")
        records[key] = _mac(name, note, lines, _MAC_WHERE, parts)
    return f.settle_parts(_MAC_WHERE, records, parts)


def _blocks(raw, headers, where):
    """Split the read at its headers: `(kind, header match, header text, lines)`."""
    if not isinstance(raw, str):
        raise PackError(f"{where}: the output is not text")
    blocks = []
    for line in raw.splitlines():
        text = line.strip()
        if not text:
            continue
        for kind, pattern in headers:
            header = pattern.fullmatch(text)
            if header is not None:
                blocks.append((kind, header, text, []))
                break
        else:
            if _HEADER_LIKE.fullmatch(text) is not None:
                raise PackError(f"{where}: unrecognised list header {text!r}")
            if not blocks:
                raise PackError(f"{where}: text before the first list header {text!r}")
            blocks[-1][3].append(text)
    return blocks


def _lists(raw, afi, headers, entry_pattern, where) -> dict[str, dict]:
    records: dict[str, dict] = {}
    fqdn: dict[str, tuple[str, dict, list]] = {}
    parts: list[dict] = []
    for kind, header, text, lines in _blocks(raw, headers, where):
        name = header.group("name")
        note = header.group("note")
        if note is not None and note not in f.GENERATED_ANNOTATIONS:
            raise PackError(f"{where}: list {name} has an unknown annotation ({note})")
        if kind == _FQDN:
            if name in fqdn:
                raise PackError(f"{where}: duplicate FQDN list name {name}")
            record = _ip_record(name, None, note, afi, where)
            block_parts: list[dict] = []
            _ip_entries(record, lines, entry_pattern, afi, where, block_parts, role_based=False)
            fqdn[name] = (text, record, block_parts)
            continue
        key = _key(kind, name, where)
        if key in records:
            raise PackError(f"{where}: duplicate list name {key}")
        if kind == f.KIND_IP:
            list_type = header.group("type").lower() if afi == "ipv4" else None
            record = _ip_record(name, list_type, note, afi, where)
            _ip_entries(record, lines, entry_pattern, afi, where, parts, role_based=False)
        elif kind == f.KIND_ROLE_BASED:
            record = _ip_record(name, None, note, afi, where, kind=kind)
            _ip_entries(record, lines, entry_pattern, afi, where, parts, role_based=True)
        else:
            record = _reflexive(name, note, text, lines, parts)
        records[key] = record
    for name, (text, block, block_parts) in fqdn.items():
        _fold(records, name, text, block, block_parts, parts)
    return f.settle_parts(where, records, parts)


def _key(kind, name, where) -> str:
    try:
        return f.list_key(kind, name)
    except f.EntryError as error:
        raise PackError(f"{where}: {error}") from None


def _ip_record(name, list_type, note, afi, where, *, kind=f.KIND_IP) -> dict:
    return {
        "key": _key(kind, name, where),
        "kind": kind,
        "present": True,
        "type": list_type,
        "entries": (),
        "system": f.system_list(name, kind, module_set=f.IOS_SYSTEM_LISTS, annotation=note),
        "hits": {},
        "time_range_state": {},
        "resolved_entries": None,
        "raw": {},
    }


def _unreadable_entries(record, reason, text, closes, detail) -> dict:
    return f.part(record["key"], f.ENTRY_FIELDS, reason, text, closes, detail)


def _ip_entries(record, lines, entry_pattern, afi, where, parts, *, role_based) -> None:
    """Parse a list's entry lines; the first line it cannot read makes them a part."""
    entries = []
    hits = {}
    states = {}
    raw = {}
    for text in lines:
        match = entry_pattern.fullmatch(text)
        if match is None:
            parts.append(_unreadable_entries(
                record, f.UNPLACEABLE_LINE, text, _CLOSES_LINE[afi],
                f"list {record['key']} has an unplaceable line"))
            return
        try:
            seq = f.number(match.group("seq"), 1, f.SEQUENCE_MAX, "sequence")
            rule, state = f.split_time_range_state(match.group("rule"))
            entry = f.parse_rule(rule, f.IOS, afi, standard=record["type"] == "standard",
                                 role_based=role_based)
        except f.UncertifiedName as error:
            parts.append(_unreadable_entries(record, f.UNCERTIFIED_NAME, text, error.closes,
                                             f"list {record['key']}: {error}"))
            return
        except f.EntryError as error:
            parts.append(_unreadable_entries(record, f.UNPLACEABLE_LINE, text,
                                             _CLOSES_LINE[afi],
                                             f"list {record['key']} line {text!r}: {error}"))
            return
        entries.append({"seq": seq, **entry})
        raw[seq] = match.group("rule")
        if match.group("hits") is not None:
            hits[seq] = int(match.group("hits"))
        if state is not None:
            states[seq] = state
    try:
        record["entries"] = f.sorted_entries(entries, f"{where} {record['key']}")
    except f.EntryError as error:
        raise PackError(str(error)) from None
    record["hits"] = hits
    record["time_range_state"] = states
    record["raw"] = raw


def _reflexive(name, note, text, lines, parts) -> dict:
    """A reflexive list: its header and session count are read; its sessions are not."""
    key = f.list_key(f.KIND_REFLEXIVE, name)
    for line in lines:
        if _SESSION.fullmatch(line) is None:
            parts.append(f.part(key, None, f.UNPLACEABLE_LINE, line, _CLOSES_LINE["ipv4"],
                                f"reflexive list {name} has an unplaceable line"))
            break
    parts.append(f.part(key, {"entries"}, f.SESSION_STATE, text, _CLOSES_SESSION,
                        f"reflexive list {name} holds {len(lines)} sessions"))
    return {
        "key": key,
        "kind": f.KIND_REFLEXIVE,
        "present": True,
        "type": None,
        "entry_count": len(lines),
        "system": f.system_list(name, f.KIND_REFLEXIVE, annotation=note),
        "hits": {},
    }


def _mac(name, note, lines, where, parts) -> dict:
    """A MAC list. Its rules print with or without sequence numbers, never mixed."""
    record = {
        "key": f.list_key(f.KIND_MAC, name),
        "kind": f.KIND_MAC,
        "present": True,
        "type": None,
        "entries": (),
        "system": f.system_list(name, f.KIND_MAC, annotation=note),
        "hits": {},
    }
    entries = []
    for text in lines:
        match = _MAC_ENTRY.fullmatch(text)
        try:
            if match is None:
                raise f.EntryError("the line is not a MAC rule")
            entry = f.parse_mac_rule(match.group("rule"))
            if match.group("seq") is not None:
                entry = {"seq": f.number(match.group("seq"), 1, f.SEQUENCE_MAX, "sequence"),
                         **entry}
        except f.EntryError as error:
            parts.append(_unreadable_entries(record, f.UNPLACEABLE_LINE, text,
                                             "a capture of this MAC rule form",
                                             f"list {record['key']} line {text!r}: {error}"))
            return record
        entries.append(entry)
    numbered = {"seq" in entry for entry in entries}
    if numbered == {True, False}:
        raise PackError(f"{where}: list {record['key']} mixes numbered and unnumbered rules")
    if numbered == {True}:
        try:
            record["entries"] = f.sorted_entries(entries, f"{where} {record['key']}")
        except f.EntryError as error:
            raise PackError(str(error)) from None
    else:
        record["entries"] = tuple(entries)
    return record


def _fold(records, name, text, block, block_parts, parts) -> None:
    """Fold an FQDN block into the IP list it resolves.

    The fold needs an extended (or IPv6) list of the same name that carries `fqdn`
    entries. Otherwise it fails closed for that name. An unreadable line in the FQDN
    block makes only the list's `resolved_entries` unreadable.
    """
    target = records.get(name)
    if target is None or target["type"] == "standard":
        parts.append(f.part(name, None, f.UNMODELLED_KIND, text, _CLOSES_FOLD,
                            f"FQDN list {name} has no extended list of the same name"))
        return
    if any(item["key"] == name for item in parts):
        return  # the list's own entries are unreadable, and resolved_entries with them
    if not any(isinstance(side, tuple) and side[0] == "fqdn" for entry in target["entries"]
               for side in (entry.get("src"), entry.get("dst"))):
        parts.append(f.part(name, None, f.UNMODELLED_KIND, text, _CLOSES_FOLD,
                            f"FQDN list {name} shadows a list with no fqdn entry"))
        return
    for item in block_parts:
        parts.append(f.part(name, {"resolved_entries"}, item["reason"], item["text"],
                            item["closes"], f"FQDN {item['detail']}"))
    if not block_parts:
        target["resolved_entries"] = block["entries"]


def attachments_from_blocks(blocks: Mapping[str, tuple[str, ...]]) -> dict[str, dict]:
    """The ACL attachments in the parsed `platform.interfaces` read.

    Gives `{afi: {interface: {in_acl, out_acl}}}`. Every interface block appears in both
    families, with None in each empty slot. An `ip access-group` or `ipv6 traffic-filter`
    line at the block's top level is an attachment and must read fully; the same words
    in a sub-mode are not interface attachments. Every other line is other interface
    configuration. A slot filled twice refuses the read.
    """
    result: dict[str, dict[str, dict]] = {"ipv4": {}, "ipv6": {}}
    for interface, lines in blocks.items():
        for afi in f.AFIS:
            result[afi][interface] = {"in_acl": None, "out_acl": None}
        for line in interface_blocks.top_level(lines):
            if not line.startswith(("ip access-group ", "ipv6 traffic-filter ")):
                continue
            slot = _SLOT.fullmatch(line)
            if slot is None:
                raise PackError(f"{_ATTACH_WHERE}: {interface} has an unreadable attachment "
                                f"line {line!r}")
            record = result[_FAMILY[slot.group("family")]][interface]
            key = f"{slot.group('dir')}_acl"
            if record[key] is not None:
                raise PackError(f"{_ATTACH_WHERE}: {interface} has two {slot.group('family')} "
                                f"{slot.group('dir')} lines")
            record[key] = slot.group("acl")
    return result


# The configuration read --------------------------------------------

_CONFIG_HEADERS = (
    ("ipv4", f.KIND_IP, re.compile(r"ip access-list (?:standard|extended) " + _NAME)),
    ("ipv4", f.KIND_ROLE_BASED, re.compile(r"ip access-list role-based " + _NAME)),
    ("ipv6", f.KIND_IP, re.compile(r"ipv6 access-list " + _NAME)),
    ("mac", f.KIND_MAC, re.compile(r"mac access-list extended " + _NAME)),
)
# A column-zero line that names an access list of a kind this parser does not know. Its
# indented lines would otherwise be read as another list's, so it refuses the read.
_CONFIG_LIST_LIKE = re.compile(r"(?:ip|ipv6|mac) access-list \S+.*")
_CONFIG_REMARK = re.compile(r"(?:sequence )?(?P<seq>[0-9]+) remark (?P<text>.*)")
_CONFIG_ENTRY = re.compile(r"(?:sequence )?(?P<seq>[0-9]+) (?P<rule>\S.*)")
_CONFIG_MAC_RULE = re.compile(r"(?:permit|deny)\s.*")


def parse_config(raw: str) -> Mapping[str, dict]:
    """Parse `show running-config | section access-list` into per-family list records.

    Gives `{family: {key: {remarks, sequences}}}` with family `ipv4`, `ipv6` or `mac`.
    `remarks` maps a sequence to the remark texts printed with it, in order; `sequences`
    is the set of entry sequences. Remarks print only here, with the sequence of the
    entry they precede (`10 remark ...` then `10 permit ...`, P-I8b). Entries are not
    parsed: the list reads are the value source. A column-zero line that is not a list
    header is other configuration the section filter matched; its indented lines are not
    read. A line inside a list block that is neither a remark nor a numbered entry, a
    header of an unknown list kind, and a repeated list refuse the read.
    """
    if not isinstance(raw, str):
        raise PackError(f"{_CONFIG_WHERE}: the output is not text")
    result: dict[str, dict[str, dict]] = {"ipv4": {}, "ipv6": {}, "mac": {}}
    current = None
    for line in raw.splitlines():
        if not line.strip():
            continue
        if not line[:1].isspace():
            current = _config_header(line.rstrip(), result)
            continue
        if current is None:
            continue
        text = line.strip()
        remark = _CONFIG_REMARK.fullmatch(text)
        if remark is not None:
            seq = f.number(remark.group("seq"), 1, f.SEQUENCE_MAX, "sequence")
            current["remarks"].setdefault(seq, ())
            current["remarks"][seq] += (remark.group("text"),)
            continue
        entry = _CONFIG_ENTRY.fullmatch(text)
        if entry is not None:
            seq = f.number(entry.group("seq"), 1, f.SEQUENCE_MAX, "sequence")
            if seq in current["sequences"]:
                raise PackError(f"{_CONFIG_WHERE}: {current['key']} repeats sequence {seq}")
            current["sequences"].add(seq)
            continue
        if current["family"] == "mac" and _CONFIG_MAC_RULE.fullmatch(text):
            continue
        raise PackError(f"{_CONFIG_WHERE}: {current['key']} has an unplaceable line {text!r}")
    return {family: {key: {"remarks": dict(record["remarks"]),
                           "sequences": frozenset(record["sequences"])}
                     for key, record in lists.items()}
            for family, lists in result.items()}


def _config_header(text: str, result: dict):
    for family, kind, pattern in _CONFIG_HEADERS:
        header = pattern.fullmatch(text)
        if header is not None:
            key = _key(kind, header.group("name"), _CONFIG_WHERE)
            if key in result[family]:
                raise PackError(f"{_CONFIG_WHERE}: duplicate {family} list {key}")
            record = {"key": key, "family": family, "remarks": {}, "sequences": set()}
            result[family][key] = record
            return record
    if _CONFIG_LIST_LIKE.fullmatch(text) is not None:
        raise PackError(f"{_CONFIG_WHERE}: unrecognised list header {text!r}")
    return None


def join_config(lists: Mapping[str, dict], config: Mapping[str, dict]) -> dict[str, dict]:
    """Join one family's list read with its configuration read (`parse_config[family]`).

    Each entry gains `remarks`, the remark texts printed with its sequence, as ios_acls
    expresses them; a remark whose sequence has no entry stays on the list record as
    `orphan_remarks`. An IP list the list read prints and the configuration does not hold
    is device-generated: `system` becomes true (rule (e); P-I8b certifies it with
    `meraki-fqdn-dns`). A configured list the list read does not print refuses the
    join: the reads disagree. Reflexive lists are never in the configuration.
    """
    joined: dict[str, dict] = {}
    for key, record in lists.items():
        record = dict(record)
        held = config.get(key)
        if held is None:
            if record["kind"] == f.KIND_IP:
                record["system"] = True
            joined[key] = record
            continue
        remarks = dict(held["remarks"])
        if "entries" in record:
            entries = []
            for entry in record["entries"]:
                texts = remarks.pop(entry.get("seq"), None)
                entries.append(entry if texts is None else {**entry, "remarks": texts})
            record["entries"] = tuple(entries)
        record["orphan_remarks"] = remarks
        joined[key] = record
    missing = sorted(set(config) - set(lists))
    if missing:
        raise PackError(f"{_CONFIG_WHERE}: the configuration holds {', '.join(missing)}, "
                        f"which the list read does not print")
    return joined


PARSERS = {
    f.IPV4_LIST: parse_ipv4_lists,
    f.IPV6_LIST: parse_ipv6_lists,
    f.MAC_LIST: parse_mac_lists,
    f.CONFIG: parse_config,
}
