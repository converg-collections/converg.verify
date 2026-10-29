# SPDX-License-Identifier: GPL-3.0-or-later
"""EtherChannel and LACP read parsers for IOS-XE.

Command text parsers and the registered LAG binding.

The reads are the IOS LAG reads declared in `lag_fields`, chosen from what a c8000v on IOS XE 17.06.05 prints. c8000v has no `show
etherchannel detail`, `show etherchannel N detail` or `show etherchannel N
port-channel` (`% Invalid input`), so no parser reads them. Each parser below
is certified where it passes byte for byte on the committed c8000v captures
named in tests/unit/fixtures/CAPTURE-NOTES.md; `CERTIFIED` says which. The
published Genie samples stay as second fixtures of the same grammar.

Records are keyed by canonical interface name (`GigabitEthernet3`,
`Port-channel5`); the name as printed stays on the record as `raw_name`.

Each parser fails closed: a device refusal (`% ...`), a line the grammar
cannot place, a duplicate key, a cut block, a count that disagrees with the
table, or a flag that disagrees with its own state byte refuses the whole
read. A word outside its table on a subject whose key was read (a member
token, a Port-channel flag pair, an `LACP Mode:` word, an `Age` rendering) is
not a refusal: the parser returns a `ParseResult` whose unreadable part names
that subject, the fields the word leaves unread, the device line and the
capture that closes it, and reads every other record as usual. A member whose
name is well formed but of an interface type the table does not hold is a
whole-record part (`uncertified_name`) keyed on the name as printed: every
check of its block still runs, and none of its fields is kept. A read with no
part returns the plain mapping, as before.
"""
from __future__ import annotations

import re
from collections.abc import Callable, Mapping
from functools import partial

from ansible_collections.converg.verify.plugins.plugin_utils.bindings import lag_fields as f
from ansible_collections.converg.verify.plugins.plugin_utils.contract import ParseResult
from ansible_collections.converg.verify.plugins.plugin_utils.packs.base import PackError
from ansible_collections.converg.verify.plugins.plugin_utils.packs.ios import PLATFORM

_PLATFORM = PLATFORM.platform
# The key domain every IOS LAG read declares: canonical interface names.
KEY_DOMAIN = f.key_domain(_PLATFORM)
_SUMMARY_WHERE = f"{PLATFORM.pack_name} {f.SUMMARY_READ}"
_INTERNAL_WHERE = f"{PLATFORM.pack_name} {f.LACP_INTERNAL_READ}"
_NEIGHBOR_WHERE = f"{PLATFORM.pack_name} {f.LACP_NEIGHBOR_READ}"
_SYS_ID_WHERE = f"{PLATFORM.pack_name} {f.SYS_ID_READ}"
_COUNTERS_WHERE = f"{PLATFORM.pack_name} {f.COUNTERS_READ}"
_MEMBERS_WHERE = f"{PLATFORM.pack_name} {f.BUNDLE_MEMBERS_READ}"
_RESETS_WHERE = f"{PLATFORM.pack_name} {f.MEMBER_RESETS_READ}"

# A flag legend line: `Flags:  D - down        P/bndl - bundled in port-channel`,
# `        A - Device is in Active mode       P - Device is in Passive mode`.
_LEGEND = re.compile(r"(?:Flags:\s+)?[A-Za-z/]+ - \S.*")

_S_IN_USE = re.compile(r"Number of channel-groups in use:\s*(?P<count>[0-9]*)")
_S_AGGREGATORS = re.compile(r"Number of aggregators:\s*(?P<count>[0-9]+)")
_S_HEADER = re.compile(r"Group\s+Port-channel\s+Protocol\s+Ports")
_S_RULE = re.compile(r"-+\+-+\+-+\+-+")
# A row: group, bundle and flags, then the protocol and members. c8000v prints
# a group with no member as `5\tPo5(RD)\t\t\t`, with no protocol at all
# (`ios_etherchannel_summary_empty_group.txt`); the published samples print `-`.
_S_ROW = re.compile(
    r"(?P<group>[0-9]+)\s+(?P<bundle>Po[0-9]+)\((?P<flags>[A-Za-z]+)\)"
    r"(?:\s+(?P<protocol>LACP|PAgP|-))?(?P<members>(?:\s+\S+)*)"
)
_S_MEMBER = re.compile(r"(?P<name>[^\s()]+)\((?P<token>[A-Za-z-]+)\)")
# Port-channel flags: R layer 3 or S layer 2, then U in use, D down, or M not in
# use because minimum links are not met. c8000v printed RU and RD
# (`lag_fields.CERTIFIED_IOS_BUNDLE_FLAGS`); SU and SD are in the published
# samples; M is in the legend only.
_S_BUNDLE_FLAGS = re.compile(r"(?P<layer>[RS])(?P<state>[UDM])")
_PROTOCOLS = {"LACP": "lacp", "PAgP": "pagp", "-": None, None: None}
# Four lines IOS prints after the table, in this order and spacing, on every
# c8000v capture and in the published csr1000v sample. They carry no value. A
# cut, reordered or respaced trailer, or any line after it, is refused.
_S_TRAILER = (
    "RU - L3 port-channel UP State",
    "SU - L2 port-channel UP state",
    "P/bndl -  Bundled",
    "S/susp  - Suspended",
)

_I_GROUP = re.compile(r"Channel group (?P<group>[0-9]+)")
_I_HEADER_1 = re.compile(r"LACP port\s+Admin\s+Oper\s+Port\s+Port")
_I_HEADER_2 = re.compile(r"Port\s+Flags\s+State\s+Priority\s+Key\s+Key\s+Number\s+State")
_I_ROW = re.compile(
    r"(?P<port>\S+)\s+(?P<flags>[SF][AP])\s+(?P<state>\S+)\s+(?P<priority>[0-9]+)\s+"
    r"(?P<admin_key>0x[0-9A-Fa-f]+)\s+(?P<oper_key>0x[0-9A-Fa-f]+)\s+"
    r"(?P<port_number>0x[0-9A-Fa-f]+)\s+(?P<port_state>0x[0-9A-Fa-f]+)"
)

# The decode rows under `Port State Flags Decode:`. c8000v
# prints five values under the four headings of the first partner row
# (`Active      Long       Long       Yes      Yes`) and four in the actor rows.
# The rows are recognised by shape, four or five words from the decode
# vocabulary, and placed without being valued: the state byte is the value.
_DECODE_WORD = r"(?:Active|Passive|Short|Long|Yes|No)"
_DECODE_ROW = re.compile(rf"{_DECODE_WORD}(?:\s+{_DECODE_WORD}){{3,4}}")


def _detail_block(role: str) -> tuple[tuple[str, re.Pattern], ...]:
    """The eleven lines of one member block of `show lacp internal|neighbor detail`."""
    return (
        ("role header", re.compile(rf"{role}\s+{role}\s+{role}")),
        ("port header", re.compile(r"Port\s+System ID\s+Port Number\s+Age\s+Flags")),
        ("port row", re.compile(
            r"(?P<port>\S+)\s+(?P<system>\S+)\s+(?P<port_number>0x[0-9A-Fa-f]+)\s+"
            r"(?P<age>\S+)\s+(?P<flags>[SF][AP])")),
        ("priority header", re.compile(rf"LACP {role}\s+{role}\s+{role}")),
        ("priority header", re.compile(r"Port Priority\s+Oper Key\s+Port State")),
        ("priority row", re.compile(
            r"(?P<priority>[0-9]+)\s+(?P<oper_key>0x[0-9A-Fa-f]+)\s+"
            r"(?P<port_state>0x[0-9A-Fa-f]+)")),
        ("decode title", re.compile(r"Port State Flags Decode:")),
        ("decode header", re.compile(r"Activity:\s+Timeout:\s+Aggregation:\s+Synchronization:")),
        ("decode row", _DECODE_ROW),
        ("decode header", re.compile(r"Collecting:\s+Distributing:\s+Defaulted:\s+Expired:")),
        ("decode row", _DECODE_ROW),
    )


_ACTOR_BLOCK = _detail_block("Actor")
_PARTNER_BLOCK = _detail_block("Partner")
_ID_GROUP = re.compile(r"Channel group (?P<group>[0-9]+)")
_ID_INFORMATION = re.compile(r"Actor \(internal\) information:")
_N_GROUP = re.compile(r"Channel group (?P<group>[0-9]+) neighbors")
_N_INFORMATION = re.compile(r"Partner's information:")
# Every Age c8000v printed is whole seconds, `0s` to `13219s`.
_AGE = re.compile(r"(?P<seconds>[0-9]+)s")

_SYS_ID = re.compile(r"(?P<priority>[0-9]+),\s*(?P<mac>\S+)")

_C_HEADER_1 = re.compile(r"LACPDUs\s+Marker\s+Marker Response\s+LACPDUs")
_C_HEADER_2 = re.compile(r"Port\s+Sent\s+Recv\s+Sent\s+Recv\s+Sent\s+Recv\s+Pkts Err")
_C_RULE = re.compile(r"-{20,}")
_C_GROUP = re.compile(r"Channel group: (?P<group>[0-9]+)")
_C_FIELDS = ("lacpdus_sent", "lacpdus_received", "markers_sent", "markers_received",
             "marker_responses_sent", "marker_responses_received", "lacpdu_errors")
_C_ROW = re.compile(r"(?P<port>\S+)" + "".join(rf"\s+(?P<{name}>[0-9]+)" for name in _C_FIELDS))
_COUNTER_LIMIT = 1 << 64

_B_ALL = re.compile(r"All IDBs List contains (?P<count>[0-9]+) configured interfaces")
_B_IDB = re.compile(r"Port: (?P<name>\S+) \(index: (?P<index>[0-9]+)\)")
_B_LIST = re.compile(r"(?P<list>Active|Passive) Member List contains (?P<count>[0-9]+) interfaces")
_B_PORT = re.compile(r"Port: (?P<name>\S+)")
_B_MODE = re.compile(r"LACP Mode: (?P<mode>\S+)")
_B_LOAD_BALANCING = re.compile(r"Load-Balancing method applied: \S+")
_B_BUCKET_TITLE = re.compile(r"Bucket Information for Flow-Based LB:")
_B_BUCKET_HEADER = re.compile(r"Interface:\s+Buckets")
_B_BUCKET_INTERFACE = re.compile(r"\S+:")
_B_BUCKETS = re.compile(r"Bucket [0-9]+\s*(?:,\s*Bucket [0-9]+\s*)*")

_R_HEADER = re.compile(
    r"(?P<name>\S+) is (?P<status>up|down|administratively down), "
    r"line protocol is (?P<protocol>up|down)\s*")
_R_RESETS = re.compile(
    r"\s+[0-9]+ output errors, [0-9]+ collisions, (?P<resets>[0-9]+) interface resets\s*")
_R_CLEARING = re.compile(r'\s+Last clearing of "show interface" counters (?P<when>\S+)\s*')


def parse_summary(raw: str) -> Mapping[str, object] | ParseResult:
    """Parse `show etherchannel summary`.

    Returns `bundles` and `members` keyed by canonical name, and the two
    counts the header states. A group with no members is kept with an empty
    member tuple: it is present. A bundle the table does not list is absent;
    the read enumerates every group, so absence is evidence (the
    `lag.bundle.present` row). A member listed twice, in
    one group or two, is refused. When the header states the number of groups
    in use, the table must list exactly that many: a count that disagrees is a
    cut table or a hidden group, and neither is evidence. A blank count claims
    nothing.

    An unknown member token is an unreadable part on that member: the record
    keeps `raw_name`, `bundle`, `group` and `raw_member_state` and has no
    `member_state`. An unknown Port-channel flag pair is an unreadable part on
    that bundle: the record keeps everything but `layer` and `oper_up`, and
    its members are read as usual. A member of unknown interface type is a
    whole-record part keyed on its printed name, and its bundle's `members`
    field is a part too (the set cannot be stated in canonical names); the
    bundle's other fields and every other member are read. Neither word is used by the count check,
    the duplicate checks or the trailer, so every whole-read check still
    holds (`lag_fields.UnknownWord`).
    """
    lines = _lines(raw, _SUMMARY_WHERE)
    parts: list = []
    in_use = aggregators = None
    seen_header = False
    table_started = False
    bundles: dict[str, dict] = {}
    members: dict[str, dict] = {}
    current: str | None = None
    trailer: int | None = None  # how many trailer lines were read, once it starts
    for line in lines:
        text = line.strip()
        if not text:
            continue
        if trailer is not None:
            trailer = _trailer_line(line, trailer)
            continue
        if table_started and line.rstrip() == _S_TRAILER[0]:
            trailer = 1
            continue
        if table_started:
            current = _summary_table_line(line, text, current, bundles, members, parts)
            continue
        if _S_RULE.fullmatch(text):
            if not seen_header:
                raise PackError(f"{_SUMMARY_WHERE}: the table rule comes before its header")
            table_started = True
        elif _S_HEADER.fullmatch(text):
            seen_header = _once(seen_header, "table header", _SUMMARY_WHERE)
        elif (match := _S_IN_USE.fullmatch(text)) is not None:
            _once(in_use is not None, "channel-groups in use line", _SUMMARY_WHERE)
            in_use = int(match["count"]) if match["count"] else -1
        elif (match := _S_AGGREGATORS.fullmatch(text)) is not None:
            _once(aggregators is not None, "aggregators line", _SUMMARY_WHERE)
            aggregators = int(match["count"])
        elif _LEGEND.fullmatch(text) is None:
            raise PackError(f"{_SUMMARY_WHERE}: unrecognized line (type {type(text).__name__})")
    if not table_started:
        raise PackError(f"{_SUMMARY_WHERE}: the output has no channel-group table")
    if trailer is not None and trailer < len(_S_TRAILER):
        raise PackError(f"{_SUMMARY_WHERE}: the trailer after the table is truncated")
    groups_in_use = None if in_use in (None, -1) else in_use
    if groups_in_use is not None and groups_in_use != len(bundles):
        raise PackError(
            f"{_SUMMARY_WHERE}: the header states {groups_in_use} channel-groups in use "
            f"but the table lists {len(bundles)}")
    return f.parse_result({
        "groups_in_use": groups_in_use,
        "aggregators": aggregators,
        "bundles": bundles,
        "members": members,
    }, parts)


def _trailer_line(line: str, read: int) -> int:
    if read == len(_S_TRAILER):
        raise PackError(f"{_SUMMARY_WHERE}: unrecognized line after the trailer (type {type(line.strip()).__name__})")
    if line.rstrip() != _S_TRAILER[read]:
        raise PackError(
            f"{_SUMMARY_WHERE}: expected the trailer line {_S_TRAILER[read]!r}, "
            f"found (type {type(line.strip()).__name__})")
    return read + 1


def _summary_table_line(line, text, current, bundles, members, parts):
    if not line[:1].isspace():
        row = _S_ROW.fullmatch(text)
        if row is None:
            raise PackError(f"{_SUMMARY_WHERE}: unrecognized line (type {type(text).__name__})")
        if row["protocol"] is None and row["members"] and not _S_MEMBER.fullmatch(row["members"].split()[0]):
            raise PackError(f"{_SUMMARY_WHERE}: unrecognized line (type {type(text).__name__})")
        printed = row["bundle"]
        name = f.interface_name(_PLATFORM, printed, _SUMMARY_WHERE)
        if name in bundles:
            raise PackError(f"{_SUMMARY_WHERE}: duplicate port-channel {name}")
        group = int(row["group"])
        if any(bundle["group"] == group for bundle in bundles.values()):
            raise PackError(f"{_SUMMARY_WHERE}: duplicate channel group {group}")
        bundles[name] = {
            "raw_name": printed,
            "group": group,
            **_bundle_flags(row["flags"], name, text, parts),
            "raw_flags": row["flags"],
            "protocol": _PROTOCOLS[row["protocol"]],
            "raw_protocol": row["protocol"] or "",
            "members": (),
        }
        _summary_members((row["members"] or "").split(), name, bundles, members, text, parts)
        return name
    if current is None:
        raise PackError(f"{_SUMMARY_WHERE}: continuation line before any group (type {type(text).__name__})")
    if not bundles[current]["raw_protocol"]:
        raise PackError(f"{_SUMMARY_WHERE} {current}: members continue a row that "
                        "prints no protocol")
    _summary_members(text.split(), current, bundles, members, text, parts)
    return current


def _bundle_flags(raw_flags: str, name: str, text: str, parts: list) -> dict:
    """`layer` and `oper_up` from the Port-channel flags, or none and one part."""
    flags = _S_BUNDLE_FLAGS.fullmatch(raw_flags)
    if flags is None:
        parts.append(f.UnknownWord(
            f"{_SUMMARY_WHERE} {name}", key=name, fields=("layer", "oper_up"),
            what="Port-channel flags", word=raw_flags, text=text,
            closes="a lab capture that prints the flags, added to the table").part())
        return {}
    return {"layer": "l3" if flags["layer"] == "R" else "l2", "oper_up": flags["state"] == "U"}


def _summary_members(tokens, bundle, bundles, members, text, parts):
    where = f"{_SUMMARY_WHERE} {bundle}"
    for token in tokens:
        match = _S_MEMBER.fullmatch(token)
        if match is None:
            raise PackError(f"{where} has an unrecognized member entry (type {type(token).__name__})")
        name = f.interface_key(_PLATFORM, match["name"], where)
        if name is None:
            f.uncertified_member(parts, match["name"], text, where)
            f.members_unlisted(parts, bundle, ("members",), text)
            continue
        if name in members:
            other = members[name]["bundle"]
            raise PackError(
                f"{where}: duplicate member {name}" if other == bundle
                else f"{where}: member {name} is also listed under {other}")
        record = {"raw_name": match["name"], "bundle": bundle,
                  "group": bundles[bundle]["group"]}
        try:
            record["member_state"] = f.ios_member_state(
                match["token"], f"{where} member {name}", key=name, text=text)
        except f.UnknownWord as word:
            parts.append(word.part())
        members[name] = record | {"raw_member_state": match["token"]}
        bundles[bundle]["members"] = (*bundles[bundle]["members"], name)


def parse_lacp_internal(raw: str) -> Mapping[str, dict] | ParseResult:
    """Parse the plain `show lacp internal` into actor records keyed by member.

    Not the declared read (that is `show lacp internal detail`, below); the
    plain form carries the same flags, priority, keys, port number and state
    byte, and is kept as a second fixture of those fields. A static (`on`)
    member is absent from this read by design. With no
    LACP group c8000v prints nothing at all, which is zero members
    (`ios_lacp_internal_empty.txt`). The Flags column must agree with the
    member's own state byte: `A`/`P` with the Activity bit and `F`/`S` with
    the Timeout bit.
    """
    lines = _lines(raw, _INTERNAL_WHERE, empty_is_zero=True)
    parts: list = []
    records: dict[str, dict] = {}
    groups: set[int] = set()
    group: int | None = None
    expected = None
    for line in lines:
        text = line.strip()
        if not text:
            continue
        if (match := _I_GROUP.fullmatch(text)) is not None:
            if expected is not None and expected != "row":
                raise PackError(f"{_INTERNAL_WHERE} channel group {group} is truncated")
            group = int(match["group"])
            if group in groups:
                raise PackError(f"{_INTERNAL_WHERE}: duplicate channel group {group}")
            groups.add(group)
            expected = "header 1"
        elif expected == "header 1" and _I_HEADER_1.fullmatch(text):
            expected = "header 2"
        elif expected == "header 2" and _I_HEADER_2.fullmatch(text):
            expected = "row"
        elif expected == "row" and (match := _I_ROW.fullmatch(text)) is not None:
            name = f.interface_key(_PLATFORM, match["port"], _INTERNAL_WHERE)
            if name in records:
                raise PackError(f"{_INTERNAL_WHERE}: duplicate member {name}")
            record = _internal_row(match, name or match["port"], group)
            if name is None:
                f.uncertified_member(parts, match["port"], text, _INTERNAL_WHERE)
            else:
                records[name] = record
        elif expected is None and _LEGEND.fullmatch(text):
            continue
        else:
            raise PackError(f"{_INTERNAL_WHERE}: unrecognized line (type {type(text).__name__})")
    if expected is not None and expected != "row":
        raise PackError(f"{_INTERNAL_WHERE} channel group {group} is truncated")
    _some_group(lines, groups, _INTERNAL_WHERE)
    return f.parse_result(records, parts)


def _internal_row(match, name, group) -> dict:
    where = f"{_INTERNAL_WHERE} member {name}"
    port_state = f.state_byte(match["port_state"], where)
    state = f.decode_state(port_state, where)
    _flags_agree(match["flags"], state, where)
    return {
        "raw_name": match["port"],
        "group": group,
        "mode": "active" if match["flags"][1] == "A" else "passive",
        "rate": "fast" if match["flags"][0] == "F" else "slow",
        "raw_flags": match["flags"],
        "raw_state": match["state"],
        "port_priority": f.unsigned(match["priority"], where, "port priority"),
        "admin_key": f.hex_number(match["admin_key"], where, "admin key"),
        "oper_key": f.hex_number(match["oper_key"], where, "oper key"),
        "port_number": f.hex_number(match["port_number"], where, "port number"),
        "state": state,
        "raw_port_state": match["port_state"],
    }


def _flags_agree(flags: str, state: dict, where: str) -> None:
    if (flags[1] == "A") != state["activity"] or (flags[0] == "F") != state["timeout"]:
        raise PackError(
            f"{where}: flags {flags} disagree with the state byte "
            f"(activity {state['activity']}, timeout {state['timeout']})")


def parse_lacp_internal_detail(raw: str) -> Mapping[str, dict] | ParseResult:
    """Parse `show lacp internal detail`, the declared `lag.lacp_internal` read.

    Actor records keyed by member: the actor system id, port number, `Age`,
    flags, port priority, oper key and state byte. Every member block must
    carry all eleven lines in order. The decode rows are placed by shape and
    not valued; the Flags column must agree with the state byte on the
    Activity and Timeout bits. No LACP group prints nothing at all, which is
    zero members (`ios_lacp_internal_detail_empty.txt`). An `Age` rendering
    other than whole seconds is an unreadable part on that member, field
    `actor_age` (the actor's own age, which no partner claim uses); the
    member's other fields are read.
    """
    records = _parse_detail(raw, _INTERNAL_WHERE, _ID_GROUP, _ID_INFORMATION, _ACTOR_BLOCK,
                            _store_actor)
    return records


def parse_lacp_neighbor_detail(raw: str) -> Mapping[str, dict] | ParseResult:
    """Parse `show lacp neighbor detail` into partner records keyed by member.

    Every member block must carry all eleven lines in order. The decode rows
    are placed by shape and not valued (c8000v prints five values under four
    headings); the state byte is the value, and the Flags column must agree
    with it on the Activity and Timeout bits. `Age` counts from the last
    LACPDU received (the silent-partner captures). At expiry c8000v clears the partner to
    `00000,0000.0000.0000` and keeps counting `Age`: that record has
    `partner_system` None and `partner_cleared` True, and is never fresh.
    No LACP group prints nothing at all, which is zero
    members (`ios_lacp_neighbor_detail_empty.txt`). An `Age` rendering other
    than whole seconds is an unreadable part on that member: `partner_age` and
    `partner_fresh`, or `partner_age` alone for a cleared partner, which is
    never fresh whatever its age. The member's other fields are read.
    """
    return _parse_detail(raw, _NEIGHBOR_WHERE, _N_GROUP, _N_INFORMATION, _PARTNER_BLOCK,
                         _store_partner)


def _parse_detail(raw, where, group_line, information_line, block_lines, store) -> dict:
    lines = _lines(raw, where, empty_is_zero=True)
    parts: list = []
    records: dict[str, dict] = {}
    groups: set[int] = set()
    group: int | None = None
    position: int | None = None  # index into block_lines of the next line, or None
    phase = "legend"
    block: list[re.Match] = []
    for line in lines:
        text = line.strip()
        if not text:
            continue
        if position is not None and position < len(block_lines):
            name, pattern = block_lines[position]
            match = pattern.fullmatch(text)
            if match is None:
                raise PackError(
                    f"{where} channel group {group}: expected the {name} line, found (type {type(text).__name__})")
            block.append(match)
            position += 1
            if position == len(block_lines):
                store(block, group, records, where, parts)
                block = []
            continue
        if (match := group_line.fullmatch(text)) is not None:
            group = int(match["group"])
            if group in groups:
                raise PackError(f"{where}: duplicate channel group {group}")
            groups.add(group)
            phase, position = "information", None
        elif phase == "information" and information_line.fullmatch(text):
            phase = "blocks"
        elif phase == "blocks" and (match := block_lines[0][1].fullmatch(text)) is not None:
            block, position = [match], 1
        elif phase == "legend" and _LEGEND.fullmatch(text):
            continue
        else:
            raise PackError(f"{where}: unrecognized line (type {type(text).__name__})")
    if position is not None and position < len(block_lines):
        raise PackError(f"{where} channel group {group}: the last block is truncated")
    if phase == "information":
        raise PackError(f"{where} channel group {group} is truncated")
    _some_group(lines, groups, where)
    return f.parse_result(records, parts)


def _some_group(lines: list[str], groups: set[int], where: str) -> None:
    """Refuse output that is not empty yet holds no channel group.

    With no LACP group c8000v prints nothing at all (the committed captures
    before the group existed and after it was removed), not a legend. A legend or a header with no group is
    what a populated table cut short looks like, so it is never zero members.
    """
    if lines and not groups:
        raise PackError(f"{where}: the output has no channel group; with no LACP group the "
                        "device prints nothing, so this is a truncated table")


def _block_fields(block: list[re.Match], records: dict, where: str, parts: list):
    """Check one member block and name its member; the caller builds the record.

    The name is None for a member of unknown interface type: the block is
    still checked in full, reported as a whole-record part, and not stored.
    The age is None for an `Age` rendering other than whole seconds.
    """
    row, values = block[2], block[5]
    name = f.interface_key(_PLATFORM, row["port"], where)
    member_where = f"{where} member {name or row['port']}"
    if name in records:
        raise PackError(f"{where}: duplicate member {name}")
    age = _AGE.fullmatch(row["age"])
    port_state = f.state_byte(values["port_state"], member_where)
    state = f.decode_state(port_state, member_where)
    _flags_agree(row["flags"], state, member_where)
    if name is None:
        f.uncertified_member(parts, row["port"], row.string, where)
    return name, member_where, row, values, None if age is None else int(age["seconds"]), state


def _keep(records: dict, parts: list, name, record: dict, age_field: str,
          unread: tuple[str, ...], row: re.Match, where: str) -> None:
    """Store a member record, or report its unknown `Age` rendering as a part first."""
    if name is None:
        return
    if record[age_field] is None:
        f.unknown_age(parts, name, unread, row["age"], row.string, where)
        del record[age_field]
    records[name] = record


def _store_actor(block: list[re.Match], group, records: dict, where: str, parts: list) -> None:
    name, member_where, row, values, age, state = _block_fields(block, records, where, parts)
    _keep(records, parts, name, {
        "raw_name": row["port"],
        "group": group,
        "actor_system": f.system_id(row["system"], "ios", member_where),
        "raw_actor_system": row["system"],
        "port_number": f.hex_number(row["port_number"], member_where, "port number"),
        "actor_age": age,
        "raw_actor_age": row["age"],
        "mode": "active" if row["flags"][1] == "A" else "passive",
        "rate": "fast" if row["flags"][0] == "F" else "slow",
        "raw_flags": row["flags"],
        "port_priority": f.unsigned(values["priority"], member_where, "port priority"),
        "oper_key": f.hex_number(values["oper_key"], member_where, "oper key"),
        "state": state,
        "raw_port_state": values["port_state"],
    }, "actor_age", ("actor_age",), row, member_where)


def _store_partner(block: list[re.Match], group, records: dict, where: str, parts: list) -> None:
    name, member_where, row, values, age, state = _block_fields(block, records, where, parts)
    system = f.system_id(row["system"], "ios", member_where)
    cleared = system == f.ZERO_SYSTEM
    _keep(records, parts, name, {
        "raw_name": row["port"],
        "group": group,
        "partner_system": None if cleared else system,
        "partner_cleared": cleared,
        "raw_partner_system": row["system"],
        "partner_port": f.hex_number(row["port_number"], member_where, "partner port number"),
        "partner_age": age,
        "raw_partner_age": row["age"],
        "partner_flags": row["flags"],
        "partner_port_priority": f.unsigned(values["priority"], member_where,
                                            "partner port priority"),
        "partner_oper_key": f.hex_number(values["oper_key"], member_where, "partner oper key"),
        "partner_state": state,
        "raw_partner_port_state": values["port_state"],
    }, "partner_age", ("partner_age",) if cleared else ("partner_age", "partner_fresh"), row,
        member_where)


def lacp_internal_covers_summary(summary: Mapping, internal: Mapping) -> None:
    """Refuse an actor read that omits an LACP member the summary lists.

    c8000v prints nothing for the LACP reads when no LACP group exists, and
    lists every member of an LACP group in the actor read whatever its state:
    bundled, suspended, hot standby and down alike (every paired round of the
    2026-09-28 captures). So an empty `lag.lacp_internal` beside a summary
    that lists an LACP group with members, or an actor read that omits one
    of those members, is two reads that disagree, `INTEGRITY_FAILED` at
    decode. This is the check the decode join calls. A member whose summary
    token was an unreadable part is still listed, so it is still required.

    It applies to the actor read only. The partner read legitimately prints
    nothing beside an LACP group whose members have never heard a partner:
    c8000v did so with both members down (`ios_etherchannel_summary_members_down.txt`,
    `ios_lacp_internal_plain_members_down.txt` and
    `ios_lacp_neighbor_detail_no_partner.txt`, one round). A member with no
    partner record has learned no partner, which is a value
    (`lag_fields.ios_member_partner`).
    """
    lacp = sorted(name for name, bundle in summary["bundles"].items()
                  if bundle["protocol"] == "lacp" and bundle["members"])
    if lacp and not internal:
        raise PackError(f"{_INTERNAL_WHERE}: the read lists no LACP member but "
                        f"{f.SUMMARY_READ} lists LACP group {', '.join(lacp)}")
    missing = sorted(member for name in lacp for member in summary["bundles"][name]["members"]
                     if member not in internal)
    if missing:
        raise PackError(f"{_INTERNAL_WHERE}: the read omits LACP member "
                        f"{', '.join(missing)} that {f.SUMMARY_READ} lists")


def parse_sys_id(raw: str) -> Mapping[str, object]:
    """Parse `show lacp sys-id`: one line, `32768, 001e.49ac.f400` or `100, 001e.49ac.f400`."""
    lines = [line.strip() for line in _lines(raw, _SYS_ID_WHERE) if line.strip()]
    if len(lines) != 1:
        raise PackError(f"{_SYS_ID_WHERE}: expected one line, found {len(lines)}")
    match = _SYS_ID.fullmatch(lines[0])
    if match is None:
        raise PackError(f"{_SYS_ID_WHERE}: unrecognized line (type {type(lines[0]).__name__})")
    priority, mac = f.system_id(lines[0], "ios", _SYS_ID_WHERE)
    return {"system_priority": priority, "system_mac": mac, "raw": lines[0]}


def parse_counters(raw: str) -> Mapping[str, dict] | ParseResult:
    """Parse `show lacp counters` into COUNTER records keyed by member.

    The all-groups form is the declared read; `show lacp N counters` prints
    the same table for one group (`ios_lacp_counters_group5.txt`). No LACP
    group prints nothing at all, which is zero members
    (`ios_lacp_counters_empty.txt`). Every value is a counter: the decode join
    uses deltas, never a value, as evidence.
    """
    lines = _lines(raw, _COUNTERS_WHERE, empty_is_zero=True)
    parts: list = []
    records: dict[str, dict] = {}
    groups: set[int] = set()
    group: int | None = None
    phase = "header 1"
    for line in lines:
        text = line.strip()
        if not text:
            continue
        if phase == "header 1" and _C_HEADER_1.fullmatch(text):
            phase = "header 2"
        elif phase == "header 2" and _C_HEADER_2.fullmatch(text):
            phase = "rule"
        elif phase == "rule" and _C_RULE.fullmatch(text):
            phase = "rows"
        elif phase == "rows" and (match := _C_GROUP.fullmatch(text)) is not None:
            group = int(match["group"])
            if group in groups:
                raise PackError(f"{_COUNTERS_WHERE}: duplicate channel group {group}")
            groups.add(group)
        elif phase == "rows" and group is not None \
                and (match := _C_ROW.fullmatch(text)) is not None:
            name = f.interface_key(_PLATFORM, match["port"], _COUNTERS_WHERE)
            if name in records:
                raise PackError(f"{_COUNTERS_WHERE}: duplicate member {name}")
            where = f"{_COUNTERS_WHERE} member {name or match['port']}"
            record = {"raw_name": match["port"], "group": group} | {
                field: f.unsigned(match[field], where, field, limit=_COUNTER_LIMIT)
                for field in _C_FIELDS}
            if name is None:
                f.uncertified_member(parts, match["port"], text, _COUNTERS_WHERE)
            else:
                records[name] = record
        else:
            raise PackError(f"{_COUNTERS_WHERE}: unrecognized line (type {type(text).__name__})")
    if lines and phase != "rows":
        raise PackError(f"{_COUNTERS_WHERE}: the counters table is truncated")
    _some_group(lines, groups, _COUNTERS_WHERE)
    return f.parse_result(records, parts)


def parse_bundle_members(raw: str) -> Mapping[str, object] | ParseResult:
    """Parse `show interfaces Port-channelN etherchannel` for one bundle.

    The read is parameterised by the bundle (`Read.parameters`); the output does not name it. Returns `configured`, the members in
    the device's index order, and `members` keyed by canonical name. "Active
    Member List" means bundled; "Passive Member List" means not bundled
    (suspended, hot standby or down). The `LACP Mode:`
    line under each port is the member's LACP mode, a `mode_source`
    (`lag_fields.ios_member_mode`). A static bundle prints no such line under
    any port (`ios_interfaces_po5_etherchannel_static.txt`): its records keep
    `raw_lacp_mode` None and have no `lacp_mode`. The first listed port fixes
    which form the read is, and a port that breaks it is refused. A word outside the table is an unreadable
    part on that member (`mode` and `mode_source`): the record keeps
    `raw_lacp_mode` and has no `lacp_mode`, and the decode join passes None
    for this source. The counts do not use the word, so they still hold. A
    port of unknown interface type is a whole-record part keyed on its printed
    name: it takes part in every count and list check under that name, and it
    is left out of `configured` and `members`, which hold canonical names
    only. The bundle's member set comes from `lag.summary`, never from this
    read.

    Every stated count must equal the ports listed under it, every listed
    port must be a configured one, and every configured port must be in
    exactly one list. The load-balancing and bucket lines are recognised and
    carry no value. A Port-channel that does not exist is `% Invalid input`
    (`ios_interfaces_po5_etherchannel_absent.txt`), a refusal, never an empty
    bundle: `lag.summary` is the read that says a bundle is absent.
    """
    lines = _lines(raw, _MEMBERS_WHERE)
    parts: list = []
    uncertified: set[str] = set()  # printed names of an unknown interface type
    configured: dict[str, int] = {}
    listed: dict[str, dict] = {}
    counts: dict[str, int] = {}
    phase = "start"
    current_list: str | None = None
    port: str | None = None  # a port whose LACP Mode line may follow
    static: bool | None = None  # no port prints an LACP Mode line; set by the first port
    for line in lines:
        text = line.strip()
        if not text:
            continue
        if port is not None:
            match = _B_MODE.fullmatch(text)
            if match is None and static is not False:
                # A static member: this line is the next item of the read.
                static = True
                listed[port]["raw_lacp_mode"] = None
                port = None
        if port is not None:
            if match is None:
                raise PackError(f"{_MEMBERS_WHERE} member {port}: expected the LACP Mode "
                                f"line, found (type {type(text).__name__})")
            if static:
                raise PackError(f"{_MEMBERS_WHERE} member {port}: an LACP Mode line after "
                                "a member that printed none")
            static = False
            try:
                if port not in uncertified:
                    listed[port]["lacp_mode"] = _bundle_member_mode(match["mode"], port, text)
            except f.UnknownWord as word:
                parts.append(word.part())
            listed[port]["raw_lacp_mode"] = match["mode"]
            port = None
            continue
        if phase == "start" and (match := _B_ALL.fullmatch(text)) is not None:
            counts["configured"] = int(match["count"])
            phase = "configured"
        elif phase == "configured" and (match := _B_IDB.fullmatch(text)) is not None:
            name = _bundle_member_key(match["name"], uncertified, parts, text)
            index = int(match["index"])
            if name in configured or index in configured.values():
                raise PackError(f"{_MEMBERS_WHERE}: duplicate configured interface {name} "
                                f"or index {index}")
            configured[name] = index
        elif (match := _B_LIST.fullmatch(text)) is not None and (
                (phase, match["list"]) in {("configured", "Active"), ("Active", "Passive")}):
            phase = current_list = match["list"]
            counts[current_list] = int(match["count"])
        elif phase in {"Active", "Passive"} and (match := _B_PORT.fullmatch(text)) is not None:
            port = f.interface_key(_PLATFORM, match["name"], _MEMBERS_WHERE) or match["name"]
            if port in listed:
                raise PackError(f"{_MEMBERS_WHERE}: member {port} is listed twice")
            listed[port] = {"raw_name": match["name"], "listed": current_list.lower(),
                            "bundled": current_list == "Active"}
        elif phase == "Passive" and _B_LOAD_BALANCING.fullmatch(text):
            phase = "load balancing"
        elif phase == "load balancing" and _B_BUCKET_TITLE.fullmatch(text):
            phase = "bucket title"
        elif phase == "bucket title" and _B_BUCKET_HEADER.fullmatch(text):
            phase = "buckets"
        elif phase == "buckets" and (_B_BUCKET_INTERFACE.fullmatch(text)
                                     or _B_BUCKETS.fullmatch(text)):
            continue
        else:
            raise PackError(f"{_MEMBERS_WHERE}: unrecognized line (type {type(text).__name__})")
    if port is not None or phase != "buckets":
        raise PackError(f"{_MEMBERS_WHERE}: the output is truncated")
    _bundle_member_counts(configured, listed, counts)
    order = [name for name in sorted(configured, key=configured.__getitem__)
             if name not in uncertified]
    return f.parse_result({
        "configured": tuple(order),
        "members": {name: listed[name] for name in order},
    }, parts)


def _bundle_member_key(printed: str, uncertified: set, parts: list, text: str) -> str:
    """The canonical name of a configured port, or its printed name when the type is unknown."""
    name = f.interface_key(_PLATFORM, printed, _MEMBERS_WHERE)
    if name is not None:
        return name
    f.uncertified_member(parts, printed, text, _MEMBERS_WHERE)
    uncertified.add(printed)
    return printed


def _bundle_member_mode(word: str, port: str, text: str) -> str:
    mode = f.IOS_BUNDLE_MEMBER_MODES.get(word)
    if mode is None:
        raise f.UnknownWord(f"{_MEMBERS_WHERE} member {port}", key=port,
                            fields=("mode", "mode_source"), what="LACP Mode", word=word,
                            text=text, closes="a lab capture that prints the word "
                            "(for an `on` member, a capture of an IOS `on` pair)")
    return mode


def _bundle_member_counts(configured: dict, listed: dict, counts: dict) -> None:
    if counts["configured"] != len(configured):
        raise PackError(f"{_MEMBERS_WHERE}: the All IDBs List states {counts['configured']} "
                        f"configured interfaces but lists {len(configured)}")
    for which in ("Active", "Passive"):
        found = sum(record["listed"] == which.lower() for record in listed.values())
        if counts[which] != found:
            raise PackError(f"{_MEMBERS_WHERE}: the {which} Member List states "
                            f"{counts[which]} interfaces but lists {found}")
    if sorted(configured.values()) != list(range(len(configured))):
        raise PackError(f"{_MEMBERS_WHERE}: the configured indexes are not 0 to "
                        f"{len(configured) - 1}")
    if set(listed) != set(configured):
        raise PackError(
            f"{_MEMBERS_WHERE}: the member lists name {sorted(listed)} but the configured "
            f"interfaces are {sorted(configured)}")


def parse_member_resets(raw: str) -> Mapping[str, object]:
    """Read the `interface resets` counter of `show interfaces {member}`.

    The IOS interval evidence for a LAG member: c8000v
    prints no member state age, so a positive delta of this transition
    counter between two reads refutes stability (`Role.COUNTER`,
    `refutes_stability=True`). The read is parameterised by the member. Only
    the header line, the `interface resets` line and the `Last clearing` line
    are read; each must appear exactly once. The clearing text is kept so a
    counter cleared between reads is visible beside the delta.
    """
    lines = _lines(raw, _RESETS_WHERE)
    header = _R_HEADER.fullmatch(lines[0]) if lines else None
    if header is None:
        raise PackError(f"{_RESETS_WHERE}: the output does not start with an interface "
                        f"status line: (type {type(lines[0].strip()).__name__})")
    found: dict[str, re.Match] = {}
    for line in lines[1:]:
        for key, pattern in (("header", _R_HEADER), ("resets", _R_RESETS),
                             ("clearing", _R_CLEARING)):
            if (match := pattern.fullmatch(line)) is not None:
                if key in found or key == "header":
                    raise PackError(f"{_RESETS_WHERE}: repeated {key} line (type {type(line.strip()).__name__})")
                found[key] = match
    missing = sorted({"resets", "clearing"} - set(found))
    if missing:
        raise PackError(f"{_RESETS_WHERE}: the output has no {' or '.join(missing)} line")
    name = f.interface_name(_PLATFORM, header["name"], _RESETS_WHERE)
    return {
        "interface": name,
        "raw_name": header["name"],
        "interface_resets": f.unsigned(found["resets"]["resets"], _RESETS_WHERE,
                                       "interface resets", limit=_COUNTER_LIMIT),
        "raw_last_clearing": found["clearing"]["when"],
    }


def _lines(raw: str, where: str, *, empty_is_zero: bool = False) -> list[str]:
    """Split output into lines, refusing non-text, a device refusal and empty output.

    Empty output is zero records only for the reads whose empty form is a
    committed c8000v capture (`empty_is_zero`): the LACP reads and the
    counters print nothing at all when no LACP group exists. The summary with
    no channel group prints its full header and an empty table, so empty
    summary output is not zero groups.
    """
    if not isinstance(raw, str):
        raise PackError(f"{where}: the output is not text")
    if not raw.strip():
        if empty_is_zero:
            return []
        raise PackError(f"{where}: the output is empty and no capture shows what empty means")
    lines = raw.splitlines()
    for line in lines:
        if line.startswith("% "):
            raise PackError(f"{where}: the device refused the command: (type {type(line.strip()).__name__})")
    return lines


def _once(seen: bool, name: str, where: str) -> bool:
    if seen:
        raise PackError(f"{where} repeats the {name}")
    return True


# Parsers keyed by read id. Literal reads are registered below; bundle-member
# and reset reads remain available for parameterized consumers.
PARSERS: Mapping[str, Callable[[str], Mapping]] = {
    f.SUMMARY_READ: parse_summary,
    f.LACP_INTERNAL_READ: parse_lacp_internal_detail,
    f.LACP_NEIGHBOR_READ: parse_lacp_neighbor_detail,
    f.SYS_ID_READ: parse_sys_id,
    f.COUNTERS_READ: parse_counters,
    f.BUNDLE_MEMBERS_READ: parse_bundle_members,
    f.MEMBER_RESETS_READ: parse_member_resets,
}

# Each parser and the committed c8000v 17.06.05 captures it passes on byte for
# byte (tests/unit/test_parse_ios_lag.py re-runs every one).
CERTIFIED: Mapping[str, tuple[str, ...]] = {
    f.SUMMARY_READ: (
        "lag_registered/ios_static_1.txt",
        "ios_etherchannel_summary_zero_groups.txt", "ios_etherchannel_summary_no_groups.txt",
        "ios_etherchannel_summary_empty_group.txt", "ios_etherchannel_summary_bndl_susp.txt",
        "ios_etherchannel_summary_down.txt", "ios_etherchannel_summary_hot_standby.txt",
        "ios_etherchannel_summary_expired_susp.txt", "ios_etherchannel_summary_members_down.txt"),
    f.LACP_INTERNAL_READ: ("ios_lacp_internal_detail.txt", "ios_lacp_internal_detail_empty.txt"),
    f.LACP_NEIGHBOR_READ: (
        "ios_lacp_neighbor_detail.txt", "ios_lacp_neighbor_detail_partner_cleared.txt",
        "ios_lacp_neighbor_detail_fast_priority.txt", "ios_lacp_neighbor_detail_empty.txt",
        "ios_lacp_neighbor_detail_no_partner.txt"),
    f.SYS_ID_READ: ("ios_lacp_sys_id_default.txt", "ios_lacp_sys_id_priority_100.txt"),
    f.COUNTERS_READ: ("ios_lacp_counters.txt", "ios_lacp_counters_group5.txt",
                      "ios_lacp_counters_empty.txt"),
    f.BUNDLE_MEMBERS_READ: (
        "ios_interfaces_po5_etherchannel.txt", "ios_interfaces_po5_etherchannel_hot_standby.txt",
        "ios_interfaces_po5_etherchannel_none_active.txt", "ios_interfaces_po5_etherchannel_static.txt"),
    f.MEMBER_RESETS_READ: ("ios_interfaces_gi3.txt",),
}


from ansible_collections.converg.verify.plugins.plugin_utils import contract as c

BUNDLE_MEMBERS = c.Read(
    f.BUNDLE_MEMBERS_READ, c.Cell(), f.IOS_COMMANDS[f.BUNDLE_MEMBERS_READ],
    lambda raw: f.json_value(parse_bundle_members(raw)), True, enumerates=False,
    parameters=("bundle",), domains={"bundle": f.bundle_parameter},
    sources={"bundle": "attribute:bundle"}, key_domain=f.key_domain(_PLATFORM),
    schema=partial(f.validate_read, read_id=f.BUNDLE_MEMBERS_READ, domain=f.key_domain(_PLATFORM)))
READS = (*f.declared_reads(_PLATFORM, PARSERS, f.IOS_COMMANDS), BUNDLE_MEMBERS)
ADAPTERS = {adapter.action: adapter for adapter in (
    f.LagAdapter(_PLATFORM, resource) for resource in ('lag_interfaces', 'lacp', 'lacp_interfaces'))}
ADMISSIONS = (*f.admissions('ios_etherchannel_summary_bndl_susp.txt'), *(
    c.Admission(attribute, field, "IOS interface configuration projects this bundle field",
                "tests/unit/fixtures/ios_interfaces_section_po5_lacp.txt", "LAG / " + field, None)
    for attribute, field in (("max_bundle", "lacp_max_bundle"), ("fast_switchover", "lacp_fast_switchover"))))
BINDING = c.Binding('lag', _PLATFORM, READS, ADMISSIONS, ADAPTERS,
                    kind_reads={"lag.member.mode": (f.BUNDLE_MEMBERS_READ,),
                                "lag.member.bundled": (f.BUNDLE_MEMBERS_READ,)})
