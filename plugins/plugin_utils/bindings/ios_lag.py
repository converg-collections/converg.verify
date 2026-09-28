# SPDX-License-Identifier: GPL-3.0-or-later
"""EtherChannel and LACP read parsers for IOS-XE. Uncertified drafts.

Pure functions over command text. Nothing here is registered yet.

Most shapes below come from published third-party output: the Cisco Genie
parser test outputs (csr1000v router form with tabs, and one Catalyst sample),
listed in tests/unit/fixtures/CAPTURE-NOTES.md. One lab capture exists: `show
etherchannel summary` on c8000v 17.06.05 with no channel group (the read-only
baseline). It certifies the legend, the zero-group table, the count lines and the
trailer. Everything else becomes certified only when re-run byte for byte on
a c8000v capture with the envelope. Interface names are kept exactly as the device printed them
(`Gi2`, `Po1`); canonical names are the decode join's job.

Each parser fails closed: a line the grammar cannot place, a duplicate key,
a cut block, or a flag that disagrees with its own state byte is refused.
"""
from __future__ import annotations

import re
from collections.abc import Callable, Mapping

from ansible_collections.converg.verify.plugins.plugin_utils.bindings import lag_fields as f
from ansible_collections.converg.verify.plugins.plugin_utils.packs.base import PackError
from ansible_collections.converg.verify.plugins.plugin_utils.packs.ios import PLATFORM

_SUMMARY_WHERE = f"{PLATFORM.pack_name} {f.SUMMARY_READ}"
_INTERNAL_WHERE = f"{PLATFORM.pack_name} {f.LACP_INTERNAL_READ}"
_NEIGHBOR_WHERE = f"{PLATFORM.pack_name} {f.LACP_NEIGHBOR_READ}"
_SYS_ID_WHERE = f"{PLATFORM.pack_name} {f.SYS_ID_READ}"

# A flag legend line: `Flags:  D - down        P/bndl - bundled in port-channel`,
# `        A - Device is in Active mode       P - Device is in Passive mode`.
_LEGEND = re.compile(r"(?:Flags:\s+)?[A-Za-z/]+ - \S.*")

_S_IN_USE = re.compile(r"Number of channel-groups in use:\s*(?P<count>[0-9]*)")
_S_AGGREGATORS = re.compile(r"Number of aggregators:\s*(?P<count>[0-9]+)")
_S_HEADER = re.compile(r"Group\s+Port-channel\s+Protocol\s+Ports")
_S_RULE = re.compile(r"-+\+-+\+-+\+-+")
_S_ROW = re.compile(
    r"(?P<group>[0-9]+)\s+(?P<bundle>Po[0-9]+)\((?P<flags>[A-Za-z]+)\)\s+"
    r"(?P<protocol>LACP|PAgP|-)(?P<members>(?:\s+\S+)*)"
)
_S_MEMBER = re.compile(r"(?P<name>[^\s()]+)\((?P<token>[A-Za-z-]+)\)")
# Port-channel flags: R layer 3 or S layer 2, then U in use, D down, or M not in
# use because minimum links are not met. RU, SU, SD and RD are in the published
# samples; M is in the legend only.
_S_BUNDLE_FLAGS = re.compile(r"(?P<layer>[RS])(?P<state>[UDM])")
_PROTOCOLS = {"LACP": "lacp", "PAgP": "pagp", "-": None}
# Four lines IOS prints after the table, in this order and spacing. Printed by
# c8000v 17.06.05 (read-only baseline) and in the published csr1000v sample, so
# the grammar reads them. They carry no value. A cut, reordered or
# respaced trailer, or any line after it, is refused.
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

_N_GROUP = re.compile(r"Channel group (?P<group>[0-9]+) neighbors")
_N_INFORMATION = re.compile(r"Partner's information:")
# One member block is these eleven lines in this order, blank lines aside.
_N_BLOCK = (
    ("partner header", re.compile(r"Partner\s+Partner\s+Partner")),
    ("port header", re.compile(r"Port\s+System ID\s+Port Number\s+Age\s+Flags")),
    ("port row", re.compile(
        r"(?P<port>\S+)\s+(?P<system>\S+)\s+(?P<port_number>0x[0-9A-Fa-f]+)\s+"
        r"(?P<age>\S+)\s+(?P<flags>[SF][AP])")),
    ("priority header", re.compile(r"LACP Partner\s+Partner\s+Partner")),
    ("priority header", re.compile(r"Port Priority\s+Oper Key\s+Port State")),
    ("priority row", re.compile(
        r"(?P<priority>[0-9]+)\s+(?P<oper_key>0x[0-9A-Fa-f]+)\s+"
        r"(?P<port_state>0x[0-9A-Fa-f]+)")),
    ("decode title", re.compile(r"Port State Flags Decode:")),
    ("decode header", re.compile(r"Activity:\s+Timeout:\s+Aggregation:\s+Synchronization:")),
    ("decode row", re.compile(
        r"(?P<activity>Active|Passive)\s+(?P<timeout>Short|Long)\s+"
        r"(?P<aggregation>Yes|No)\s+(?P<synchronization>Yes|No)")),
    ("decode header", re.compile(r"Collecting:\s+Distributing:\s+Defaulted:\s+Expired:")),
    ("decode row", re.compile(
        r"(?P<collecting>Yes|No)\s+(?P<distributing>Yes|No)\s+"
        r"(?P<defaulted>Yes|No)\s+(?P<expired>Yes|No)")),
)
_N_AGE = re.compile(r"(?P<seconds>[0-9]+)s")
_DECODE_WORDS = {"Active": True, "Passive": False, "Short": True, "Long": False,
                 "Yes": True, "No": False}

_SYS_ID = re.compile(r"(?P<priority>[0-9]+),\s*(?P<mac>\S+)")


def parse_summary(raw: str) -> Mapping[str, object]:
    """Parse `show etherchannel summary`.

    Returns `bundles` keyed by the printed Port-channel name, `members` keyed by
    the printed member name, and the two counts the header states. A group with
    no members is kept with an empty member tuple. A member listed twice, in
    one group or two, is refused. When the header states the number of groups
    in use, the table must list exactly that many: a count that
    disagrees is a cut table or a hidden group, and neither is evidence. A
    blank count claims nothing. With no channel group, c8000v prints the legend,
    `0` for both counts and the table header with no rows; that is an empty
    enumeration, certified by the read-only baseline capture.

    An unknown member token or Port-channel flag is an unknown word on that
    member or bundle (`lag_fields.UnknownWord`); until the partial-read type
    exists it refuses the read.
    """
    lines = _lines(raw, _SUMMARY_WHERE)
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
            current = _summary_table_line(line, text, current, bundles, members)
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
            raise PackError(f"{_SUMMARY_WHERE}: unrecognized line {text!r}")
    if not table_started:
        raise PackError(f"{_SUMMARY_WHERE}: the output has no channel-group table")
    if trailer is not None and trailer < len(_S_TRAILER):
        raise PackError(f"{_SUMMARY_WHERE}: the trailer after the table is truncated")
    groups_in_use = None if in_use in (None, -1) else in_use
    if groups_in_use is not None and groups_in_use != len(bundles):
        raise PackError(
            f"{_SUMMARY_WHERE}: the header states {groups_in_use} channel-groups in use "
            f"but the table lists {len(bundles)}")
    return {
        "groups_in_use": groups_in_use,
        "aggregators": aggregators,
        "bundles": bundles,
        "members": members,
    }


def _trailer_line(line: str, read: int) -> int:
    if read == len(_S_TRAILER):
        raise PackError(f"{_SUMMARY_WHERE}: unrecognized line after the trailer {line.strip()!r}")
    if line.rstrip() != _S_TRAILER[read]:
        raise PackError(
            f"{_SUMMARY_WHERE}: expected the trailer line {_S_TRAILER[read]!r}, "
            f"found {line.strip()!r}")
    return read + 1


def _summary_table_line(line, text, current, bundles, members):
    if not line[:1].isspace():
        row = _S_ROW.fullmatch(text)
        if row is None:
            raise PackError(f"{_SUMMARY_WHERE}: unrecognized line {text!r}")
        name = row["bundle"]
        if name in bundles:
            raise PackError(f"{_SUMMARY_WHERE}: duplicate port-channel {name}")
        group = int(row["group"])
        if any(bundle["group"] == group for bundle in bundles.values()):
            raise PackError(f"{_SUMMARY_WHERE}: duplicate channel group {group}")
        flags = _S_BUNDLE_FLAGS.fullmatch(row["flags"])
        if flags is None:
            raise f.UnknownWord(
                f"{_SUMMARY_WHERE} {name}", key=name, fields=("layer", "oper_up"),
                what="Port-channel flags", word=row["flags"], text=text,
                closes="a c8000v capture with one member excluded from a live bundle")
        bundles[name] = {
            "group": group,
            "layer": "l3" if flags["layer"] == "R" else "l2",
            "oper_up": flags["state"] == "U",
            "raw_flags": row["flags"],
            "protocol": _PROTOCOLS[row["protocol"]],
            "raw_protocol": row["protocol"],
            "members": (),
        }
        _summary_members(row["members"].split(), name, bundles, members, text)
        return name
    if current is None:
        raise PackError(f"{_SUMMARY_WHERE}: continuation line before any group {text!r}")
    _summary_members(text.split(), current, bundles, members, text)
    return current


def _summary_members(tokens, bundle, bundles, members, text):
    where = f"{_SUMMARY_WHERE} {bundle}"
    for token in tokens:
        match = _S_MEMBER.fullmatch(token)
        if match is None:
            raise PackError(f"{where} has an unrecognized member entry {token!r}")
        name = match["name"]
        if name in members:
            other = members[name]["bundle"]
            raise PackError(
                f"{where}: duplicate member {name}" if other == bundle
                else f"{where}: member {name} is also listed under {other}")
        members[name] = {
            "bundle": bundle,
            "group": bundles[bundle]["group"],
            "member_state": f.ios_member_state(match["token"], f"{where} member {name}",
                                               key=name, text=text),
            "raw_member_state": match["token"],
        }
        bundles[bundle]["members"] = (*bundles[bundle]["members"], name)


def parse_lacp_internal(raw: str) -> Mapping[str, dict]:
    """Parse `show lacp internal` into actor records keyed by printed member name.

    A static (`on`) member is absent from this read by design. The Flags column
    must agree with the member's own state byte: `A`/`P` with the Activity bit
    and `F`/`S` with the Timeout bit.
    """
    lines = _lines(raw, _INTERNAL_WHERE)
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
            record = _internal_row(match, group)
            if match["port"] in records:
                raise PackError(f"{_INTERNAL_WHERE}: duplicate member {match['port']}")
            records[match["port"]] = record
        elif expected is None and _LEGEND.fullmatch(text):
            continue
        else:
            raise PackError(f"{_INTERNAL_WHERE}: unrecognized line {text!r}")
    if expected is not None and expected != "row":
        raise PackError(f"{_INTERNAL_WHERE} channel group {group} is truncated")
    return records


def _internal_row(match, group) -> dict:
    where = f"{_INTERNAL_WHERE} member {match['port']}"
    port_state = f.state_byte(match["port_state"], where)
    state = f.decode_state(port_state, where)
    _flags_agree(match["flags"], state, where)
    return {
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


def parse_lacp_neighbor_detail(raw: str) -> Mapping[str, dict]:
    """Parse `show lacp neighbor detail` into partner records keyed by member name.

    Each member block must carry all eleven lines in order. The decoded words
    the device prints must equal the decode of the state byte it prints, and the
    Flags column must agree with the same byte. The partner Age is kept in
    seconds; that it counts from the last LACPDU received is unverified until
    a capture watches it grow while the partner is silent.
    """
    lines = _lines(raw, _NEIGHBOR_WHERE)
    records: dict[str, dict] = {}
    groups: set[int] = set()
    group: int | None = None
    position: int | None = None  # index into _N_BLOCK of the next line, or None
    phase = "legend"
    block: list[re.Match] = []
    for line in lines:
        text = line.strip()
        if not text:
            continue
        if position is not None and position < len(_N_BLOCK):
            name, pattern = _N_BLOCK[position]
            match = pattern.fullmatch(text)
            if match is None:
                raise PackError(
                    f"{_NEIGHBOR_WHERE} channel group {group}: expected the {name} line, "
                    f"found {text!r}")
            block.append(match)
            position += 1
            if position == len(_N_BLOCK):
                _store_neighbor(block, group, records)
                block = []
            continue
        if (match := _N_GROUP.fullmatch(text)) is not None:
            group = int(match["group"])
            if group in groups:
                raise PackError(f"{_NEIGHBOR_WHERE}: duplicate channel group {group}")
            groups.add(group)
            phase, position = "information", None
        elif phase == "information" and _N_INFORMATION.fullmatch(text):
            phase = "blocks"
        elif phase == "blocks" and _N_BLOCK[0][1].fullmatch(text):
            block, position = [], 1
            block.append(_N_BLOCK[0][1].fullmatch(text))
        elif phase == "legend" and _LEGEND.fullmatch(text):
            continue
        else:
            raise PackError(f"{_NEIGHBOR_WHERE}: unrecognized line {text!r}")
    if position is not None and position < len(_N_BLOCK):
        raise PackError(f"{_NEIGHBOR_WHERE} channel group {group}: the last block is truncated")
    if phase == "information":
        raise PackError(f"{_NEIGHBOR_WHERE} channel group {group} is truncated")
    return records


def _store_neighbor(block: list[re.Match], group, records: dict) -> None:
    row, values = block[2], block[5]
    port = row["port"]
    where = f"{_NEIGHBOR_WHERE} member {port}"
    if port in records:
        raise PackError(f"{_NEIGHBOR_WHERE}: duplicate member {port}")
    age = _N_AGE.fullmatch(row["age"])
    if age is None:
        raise PackError(f"{where} has an unknown partner age {row['age']!r}")
    port_state = f.state_byte(values["port_state"], where)
    state = f.decode_state(port_state, where)
    printed = {name: _DECODE_WORDS[match[name]]
               for match in (block[8], block[10]) for name in match.groupdict()}
    if printed != state:
        raise PackError(
            f"{where}: the printed decode disagrees with the state byte {values['port_state']}")
    _flags_agree(row["flags"], state, where)
    records[port] = {
        "group": group,
        "partner_system": f.system_id(row["system"], "ios", where),
        "raw_partner_system": row["system"],
        "partner_port": f.hex_number(row["port_number"], where, "partner port number"),
        "partner_age": int(age["seconds"]),
        "raw_partner_age": row["age"],
        "partner_flags": row["flags"],
        "partner_port_priority": f.unsigned(values["priority"], where, "partner port priority"),
        "partner_oper_key": f.hex_number(values["oper_key"], where, "partner oper key"),
        "partner_state": state,
        "raw_partner_port_state": values["port_state"],
    }


def parse_sys_id(raw: str) -> Mapping[str, object]:
    """Parse `show lacp sys-id`: one line, `32768, 001e.49ff.3caf`."""
    lines = [line.strip() for line in _lines(raw, _SYS_ID_WHERE) if line.strip()]
    if len(lines) != 1:
        raise PackError(f"{_SYS_ID_WHERE}: expected one line, found {len(lines)}")
    match = _SYS_ID.fullmatch(lines[0])
    if match is None:
        raise PackError(f"{_SYS_ID_WHERE}: unrecognized line {lines[0]!r}")
    priority, mac = f.system_id(lines[0], "ios", _SYS_ID_WHERE)
    return {"system_priority": priority, "system_mac": mac, "raw": lines[0]}


def _lines(raw: str, where: str) -> list[str]:
    """Split output into lines, refusing non-text and wholly empty output.

    With no channel group, c8000v prints the full summary header and an empty
    table (read-only baseline capture), so empty summary output is not zero groups. What
    the three LACP reads print with no LACP member is not captured yet, so
    empty output cannot stand for zero members there either.
    """
    if not isinstance(raw, str):
        raise PackError(f"{where}: the output is not text")
    if not raw.strip():
        raise PackError(f"{where}: the output is empty and no capture shows what empty means")
    return raw.splitlines()


def _once(seen: bool, name: str, where: str) -> bool:
    if seen:
        raise PackError(f"{where} repeats the {name}")
    return True


# Draft parsers keyed by their read ids. Not a registry: the Binding that
# declares these reads waits for the partial-read type and the category reshape.
PARSERS: Mapping[str, Callable[[str], Mapping]] = {
    f.SUMMARY_READ: parse_summary,
    f.LACP_INTERNAL_READ: parse_lacp_internal,
    f.LACP_NEIGHBOR_READ: parse_lacp_neighbor_detail,
    f.SYS_ID_READ: parse_sys_id,
}
