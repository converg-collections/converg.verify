# SPDX-License-Identifier: GPL-3.0-or-later
"""ACL read parsers for IOS-XE. List reads are registered in both IP families.

Certified by real captures on ios-01 (c8000v, IOS XE 17.06.05), byte for byte:
`CERTIFIED` names, per read, the captures each parser reads in full (see
tests/unit/fixtures/CAPTURE-NOTES.md). Published samples (Genie golden outputs, Cisco
documentation, the cisco.ios unit test inputs) cover the forms the lab cannot produce.

- `show ip access-lists` (`acl.list`)
- `show ipv6 access-list` (`acl.list`)
- `show access-lists` (`acl.mac_list`): MAC lists print only here
- `show running-config | section ^(ip|ipv6) access-list` (`acl.config`): remarks and the lists the
  configuration holds, joined to the list read by `join_config`. A configuration read,
  projected to typed list metadata and remark digests before evidence storage.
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
unreadable part of that list; `settle_parts` removes its unreadable values and
returns the readable records with every named part.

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

_V4_WHERE = f"{PLATFORM.pack_name} {f.LIST} ipv4"
_V6_WHERE = f"{PLATFORM.pack_name} {f.LIST} ipv6"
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
    (f.LIST, "ipv4"): "P-I6, P-I8b, P-I9, P-I10r, N-I1, N-I2, N-I7, M1a, M1b, M5 on ios-01 "
                      "17.06.05",
    (f.LIST, "ipv6"): "P-I8b, P-I10r on ios-01 17.06.05",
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
    content is read by `acl.list` and `acl.list`, not here.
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
            raise PackError(f"{_MAC_WHERE}: list {name} has an unknown annotation (type {type(note).__name__})")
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
                raise PackError(f"{where}: unrecognised list header (type {type(text).__name__})")
            if not blocks:
                raise PackError(f"{where}: text before the first list header (type {type(text).__name__})")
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
            raise PackError(f"{where}: list {name} has an unknown annotation (type {type(note).__name__})")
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
                                             f"list {record['key']} line (type {type(text).__name__}): {error}"))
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
                                             f"list {record['key']} line (type {type(text).__name__}): {error}"))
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


def attachments_from_blocks(blocks: Mapping[str, dict]) -> dict[str, dict]:
    """Read ACL slots from the shared, typed configuration projection."""
    return interface_blocks.attachment_slots(blocks)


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
    """Project ACL headers, sequences and remark digests before evidence storage.

    Gives `{family: {key: {remarks, sequences}}}` with family `ipv4`, `ipv6` or `mac`.
    `remarks` maps a sequence to the remark digests printed with it, in order; `sequences`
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
    block = 0
    for line_number, line in enumerate(raw.splitlines(), 1):
        if not line.strip():
            continue
        if not line[:1].isspace():
            block += 1
            try:
                current = _config_header(line.rstrip(), result)
            except (PackError, f.EntryError):
                raise PackError(f"ACL configuration line {line_number}, block {block}: invalid or duplicate list header") from None
            continue
        if current is None:
            continue
        text = line.strip()
        remark = _CONFIG_REMARK.fullmatch(text)
        if remark is not None:
            seq = _config_sequence(remark.group("seq"), line_number, block)
            current["remarks"].setdefault(seq, ())
            current["remarks"][seq] += (f.remark_digest(remark.group("text")),)
            continue
        entry = _CONFIG_ENTRY.fullmatch(text)
        if entry is not None:
            seq = _config_sequence(entry.group("seq"), line_number, block)
            if seq in current["sequences"]:
                raise PackError(f"ACL configuration line {line_number}, block {block}: repeated sequence")
            current["sequences"].add(seq)
            continue
        if current["family"] == "mac" and _CONFIG_MAC_RULE.fullmatch(text):
            continue
        raise PackError(f"ACL configuration line {line_number}, block {block}: unplaceable line")
    value = {family: {key: {"remarks": dict(record["remarks"]),
                            "sequences": frozenset(record["sequences"])}
                      for key, record in lists.items()}
             for family, lists in result.items()}
    return f.settle_parts(_CONFIG_WHERE, value, ())


def _config_sequence(value, line, block):
    try:
        return f.number(value, 1, f.SEQUENCE_MAX, "sequence")
    except f.EntryError:
        raise PackError(f"ACL configuration line {line}, block {block}: invalid sequence") from None


def _config_header(text: str, result: dict):
    for family, kind, pattern in _CONFIG_HEADERS:
        header = pattern.fullmatch(text)
        if header is not None:
            key = _key(kind, header.group("name"), _CONFIG_WHERE)
            if key in result[family]:
                raise PackError("duplicate list header")
            record = {"key": key, "family": family, "remarks": {}, "sequences": set()}
            result[family][key] = record
            return record
    if _CONFIG_LIST_LIKE.fullmatch(text) is not None:
        raise PackError("unrecognised list header")
    return None


def join_config(lists: Mapping[str, dict], config: Mapping[str, dict]) -> dict[str, dict]:
    """Use the category's configuration join, preserving the parser error boundary."""
    try:
        return acl.join_config(lists, config)
    except ValueError as error:
        raise PackError(str(error)) from None


PARSERS = {
    (f.LIST, "ipv4"): parse_ipv4_lists,
    (f.LIST, "ipv6"): parse_ipv6_lists,
    f.MAC_LIST: parse_mac_lists,
    f.CONFIG: parse_config,
}


from ansible_collections.converg.verify.plugins.plugin_utils import contract as c
from ansible_collections.converg.verify.plugins.plugin_utils.categories import acl

# Anchored headers exclude unrelated lines containing "access-list". The projection
# still discards every rule body and hashes remarks before storage if a device returns
# broader output. The stored schema permits only sequence numbers and digests.
CONFIG_COMMAND = "show running-config | section ^(ip|ipv6) access-list"
READS = tuple(
    c.Read(f.LIST, cell, command, parser, True, enumerates=True, key_domain=acl.key_domain, schema=f.validate_lists)
    for cell, command, parser in zip(acl.CELLS, ("show ip access-lists", "show ipv6 access-list"),
                                     (parse_ipv4_lists, parse_ipv6_lists))
) + tuple(c.Read(f.CONFIG, cell, CONFIG_COMMAND, parse_config, True, enumerates=True,
                 key_domain=acl.key_domain, schema=f.validate_config)
          for cell in acl.CELLS)
BINDING = c.Binding(
    "acl", PLATFORM.platform, READS,
    tuple(c.Admission(name, name, "device ACL capture and canonical task grammar",
                      "tests/unit/fixtures/ios_acl_ipv4_ni1.txt", "ACL list and remark projection")
          for name in ("present", "type", "entries")),
    {"cisco.ios.ios_acls": f.AclsAdapter("ios")},
    kind_reads={kind: (f.CONFIG,) for kind in (acl.PRESENT, acl.ORDERED, acl.EXACT)},
)
