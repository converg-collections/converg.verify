# SPDX-License-Identifier: GPL-3.0-or-later
"""OSPF read parsers for IOS-XE.

Pure parsers with literal and parameterised OSPFv2 reads.

Certified shapes, all from IOS-XE 17.06.05 captures in tests/unit/fixtures:
- `show ip ospf neighbor detail`: broadcast-segment neighbors in states FULL,
  2WAY and EXSTART, one router on two interfaces, the uptime line in the
  hh:mm:ss and NdHHh forms, the `Link State retransmission due in` trailer line,
  and the empty output.
- `show ip ospf interface`: broadcast interfaces in states DR, BDR and DROTHER,
  with and without a BDR, and a loopback block (network type LOOPBACK, no state).
- `show ipv6 ospf neighbor detail` and `show ipv6 ospf interface` (OSPFv3, process 1,
  one FULL adjacency on a broadcast link, and the empty output of a device with no
  OSPFv3 process), read by their own parsers, `parse_neighbor_detail_v3` and
  `parse_interface_v3`.
The OSPFv2 parsers return a ParseResult. A record whose key the header rule read in
full, but one of whose lines or words is not certified, keeps its readable
fields, and the fields it could not read become an unreadable part on its key:
an unknown word (reason unknown_word) or a line that opens like a line the
parser reads but breaks its grammar (reason unplaceable_line). Every other
record still reads. A block whose network type is not read has no certified
shape, so only its header and process line are read.

Structural breaks refuse the whole read by name, never skipped: text before the
first block, a cut block, a damaged block start inside a block, a header that
does not match in full, a duplicate key, a count that disagrees with its list, a
damaged line that carries the key or a count, and a damaged copy of a line
beside another copy.
"""
from __future__ import annotations

import re
from typing import NamedTuple

from ansible_collections.converg.verify.plugins.plugin_utils import contract as c
from ansible_collections.converg.verify.plugins.plugin_utils.age import ios_duration
from ansible_collections.converg.verify.plugins.plugin_utils.bindings import ospf_fields as f
from ansible_collections.converg.verify.plugins.plugin_utils.contract import ParseResult
from ansible_collections.converg.verify.plugins.plugin_utils.packs.base import PackError
from ansible_collections.converg.verify.plugins.plugin_utils.packs.ios import PLATFORM

_NEIGHBOR_WHERE = f"{PLATFORM.pack_name} {f.NEIGHBOR_READ}"
_INTERFACE_WHERE = f"{PLATFORM.pack_name} {f.INTERFACE_READ}"

# A line's last field stops at a comma or a space, so text after it is named
# exactly as unread trailing text rather than folded into the field.
_N_START = re.compile(r"Neighbor (?P<router_id>\S+), interface address (?P<address>\S+)")
_N_AREA = re.compile(r"In the area (?P<area>\S+) via interface (?P<interface>[^\s,]+)")
_N_STATE = re.compile(
    r"Neighbor priority is (?P<priority>\d+), State is (?P<state>\S+), "
    r"(?P<changes>\d+) state changes?"
)
_N_ROLES = re.compile(r"DR is (?P<dr>\S+) BDR is (?P<bdr>[^\s,]+)")
# The uptime renderings the shared IOS duration grammar knows. hh:mm:ss and NdHHh
# are captured on OSPF; NwNd and NyNNw are kept, uncertified, as that grammar keeps
# them for BGP.
_N_UP = re.compile(
    r"Neighbor is up for (?P<uptime>\d{2}:\d{2}:\d{2}|\d+d\d{1,2}h|\d+w\dd|\d+y\d{1,2}w)"
)
_N_TAIL = re.compile(r"Last retransmission scan time is \d+ msec, maximum is \d+ msec")
# Printed after the tail line while a link state retransmission is pending.
_N_TRAILER = re.compile(r"Link State retransmission due in \d+ msec")

_I_START = re.compile(
    r"(?P<interface>\S+) is (?P<status>[^,]+), line protocol is (?P<protocol>\S+)"
)
_I_ADDRESS = re.compile(
    r"Internet Address (?P<address>\S+)/(?P<length>\d+), Interface ID \d+, Area (?P<area>[^\s,]+)"
)
_I_PROCESS = re.compile(
    r"Process ID (?P<process>\d+), Router ID (?P<router_id>\S+), "
    r"Network Type (?P<network_type>\S+), Cost: (?P<cost>\d+)"
)
_I_STATE = re.compile(
    r"Transmit Delay is \d+ sec, State (?P<state>\S+), Priority (?P<priority>\d+)"
)
_I_DR = re.compile(
    r"Designated Router \(ID\) (?P<router_id>\S+), Interface address (?P<address>[^\s,]+)"
)
_I_BDR = re.compile(
    r"Backup Designated router \(ID\) (?P<router_id>\S+), Interface address (?P<address>[^\s,]+)"
)
_I_COUNTS = re.compile(
    r"Neighbor Count is (?P<count>\d+), Adjacent neighbor count is (?P<adjacent>\d+)"
)
# Every captured adjacency line names the neighbor's role in parentheses.
_I_ADJACENT = re.compile(r"Adjacent with neighbor (?P<router_id>\S+)\s+\((?P<role>[^()]+)\)")
_I_TAIL = re.compile(r"Suppress hello for \d+ neighbor\(s\)")
_I_LOOPBACK_TAIL = re.compile(r"Loopback interface is treated as a stub Host")
# The captured timer rendering is hh:mm:ss. Any other rendering (msec, a word) is
# not captured, so it is refused rather than read as a running timer.
_I_HELLO_DUE = re.compile(r"Hello due in (?P<due>\d{2}:[0-5]\d:[0-5]\d)")


class _Claim(NamedTuple):
    """A line the parser reads, found by its opening words and read by its grammar.

    Every line that opens with `prefix` claims to be this line. A damaged or
    unfamiliar rendering of a line the parser reads is never skipped while a
    well-formed copy, or nothing, stands in for it. When a line breaks `grammar`
    and it is the only copy in its block, `fields` names the record fields it
    carries, and those fields become an unreadable part. A None `fields` marks a
    line whose damage is structural (it carries the key, a count or the block
    end), so a damaged copy refuses the read. A None grammar marks a line that
    must never appear in a block body. Prefixes are compared without case and are
    disjoint within one read.
    """

    name: str
    prefix: re.Pattern
    grammar: re.Pattern | None
    fields: tuple[str, ...] | None = None


def _claim(name: str, prefix: str, grammar: re.Pattern | None,
           fields: tuple[str, ...] | None = None) -> _Claim:
    return _Claim(name, re.compile(prefix, re.IGNORECASE), grammar, fields)


class _Broken(NamedTuple):
    """A line that opens like a claimed line but breaks its grammar."""

    claim: _Claim
    text: str
    # The text after the last field when the grammar matched the line's start.
    trailing: str | None

    def refusal(self, where: str) -> PackError:
        if self.trailing is not None:
            return f.UnreadText(where, self.claim.name, self.trailing)
        return PackError(f"{where} has a malformed {self.claim.name} line (type {type(self.text).__name__})")

    def unread(self, record: f.Record) -> object:
        """Make the claim's fields a part on `record` and return UNREAD."""
        shown = self.trailing if self.trailing is not None else self.text
        return record.add(self.claim.fields, f.UNPLACEABLE_LINE, f"{self.claim.name}: {shown}",
                          f.closes_line(self.claim.name))


# Every line each read consumes. The tail and trailer lines are placed by _tail;
# a start line never belongs in a block body, so any body line opening like one is
# a damaged start and is refused.
_N_START_LINE = _claim("neighbor start", r"Neighbor\b(?! priority\b| is up\b)", None)
# The area line carries the interface half of the record key, so it is never a part.
_N_AREA_LINE = _claim("area and interface", r"In the area\b", _N_AREA)
_N_STATE_LINE = _claim("priority and state", r"Neighbor priority\b", _N_STATE,
                       ("priority", "state", "raw_state", "state_changes"))
_N_ROLES_LINE = _claim("DR and BDR", r"DR is\b", _N_ROLES,
                       ("dr_address", "bdr_address", "neighbor_role", "raw_role"))
_N_UP_LINE = _claim("uptime", r"Neighbor is up\b", _N_UP, ("uptime",))
_N_LINES = (
    _N_START_LINE, _N_AREA_LINE, _N_STATE_LINE, _N_ROLES_LINE, _N_UP_LINE,
    _claim("retransmission scan time", r"Last retransmission scan time\b", _N_TAIL),
    _claim("link state retransmission", r"Link State retransmission\b", _N_TRAILER),
)

# The fields a block's network type governs: which lines the block prints, which
# are required and which line ends it all depend on the type. A block whose type
# is not read has no certified shape, so none of these fields is read.
_SHAPED = (
    "area", "raw_area", "address", "prefix_length", "local_role", "raw_local_state",
    "passive", "priority", "dr_router_id", "bdr_router_id", "neighbor_count",
    "adjacent_count", "adjacent_neighbors",
)
_I_START_LINE = _claim("interface start", r".*\bline protocol is\b", None)
_I_ADDRESS_LINE = _claim("internet address and area", r"Internet Address\b", _I_ADDRESS,
                         ("address", "prefix_length", "area", "raw_area"))
_I_PROCESS_LINE = _claim("process and router id", r"Process ID\b", _I_PROCESS,
                         ("process", "router_id", "network_type", "raw_network_type", "cost",
                          *_SHAPED))
_I_STATE_LINE = _claim("state and priority", r"Transmit Delay\b", _I_STATE,
                       ("local_role", "raw_local_state", "priority"))
# The local role and the adjacency roles are checked against the elected routers,
# so an elected router line that is not read leaves both unchecked and unread.
_I_DR_LINE = _claim("designated router", r"Designated Router\b", _I_DR,
                    ("dr_router_id", "local_role", "adjacent_neighbors"))
_I_BDR_LINE = _claim("backup designated router", r"Backup Designated router\b", _I_BDR,
                     ("bdr_router_id", "local_role", "adjacent_neighbors"))
# The count line feeds the adjacency count check, so it is never a part.
_I_COUNTS_LINE = _claim("neighbor count", r"Neighbor Count\b", _I_COUNTS)
_I_ADJACENT_LINE = _claim("neighbor adjacency", r"Adjacent with\b", _I_ADJACENT,
                          ("adjacent_neighbors",))
_I_TAIL_LINE = _claim("suppress hello", r"Suppress hello\b", _I_TAIL)
_I_HELLO_DUE_LINE = _claim("hello due", r"Hello due\b", _I_HELLO_DUE, ("passive",))
_I_PASSIVE_LINE = _claim("passive interface", r"No Hellos\b", re.compile(r"No Hellos \(Passive interface\)"), ("passive",))
_I_LINES = (
    _I_START_LINE,
    _I_ADDRESS_LINE, _I_PROCESS_LINE, _I_STATE_LINE, _I_DR_LINE, _I_BDR_LINE,
    _I_COUNTS_LINE, _I_ADJACENT_LINE, _I_TAIL_LINE, _I_HELLO_DUE_LINE, _I_PASSIVE_LINE,
    _claim("stub host", r"Loopback interface\b", _I_LOOPBACK_TAIL),
)

# Words are admitted only once a capture shows them. Any other word is an
# unreadable part on its record (reason unknown_word), never a guess. The local
# role is None only for a loopback block, which prints no state line at all.
_LOCAL_ROLES = {"DR": "DR", "BDR": "BDR", "DROTHER": "DROTHER"}
_ADJACENT_ROLES = {"Designated Router": "DR", "Backup Designated Router": "BDR"}
# The interface header is shared with `show interfaces` and `show ip interface`.
# OSPF captures print only up/up. The IOS captures of 2026-09-28 print the same
# header as `administratively down` and `down`, with protocol `down`, but no OSPF
# read of a shut interface is captured yet, so those words stay parts until the
# OSPF capture of a shut interface certifies them.
_LINE_STATUS = {"up": "up"}
_LINE_PROTOCOL = {"up": "up"}
_SHUT_CAPTURE = ("a capture of the OSPF interface read with one OSPF interface shut, "
                 "which certifies the word for this read")
_LINE_STATUS_CLOSES = {"down": _SHUT_CAPTURE, "administratively down": _SHUT_CAPTURE}
_LINE_PROTOCOL_CLOSES = {"down": _SHUT_CAPTURE}
_NETWORK_TYPES = {"BROADCAST": "broadcast", "LOOPBACK": "loopback"}
_LOOPBACK = "LOOPBACK"
# Lines a loopback block never prints. Any of them in a LOOPBACK block is a shape
# no capture shows, so the block is refused.
_NOT_IN_LOOPBACK = (
    _I_STATE_LINE, _I_COUNTS_LINE, _I_DR_LINE, _I_BDR_LINE, _I_HELLO_DUE_LINE,
    _I_TAIL_LINE, _I_ADJACENT_LINE,
)


def _no_process(raw):
    return isinstance(raw, str) and re.fullmatch(r'%OSPF: No router process [1-9][0-9]*', raw.strip()) is not None


def _missing_process():
    return c.ParseResult({}, (c.Unreadable('', None, 'cell_not_readable', 'the device has no OSPF process with that id',
                                           'OSPF process selection'),))


def parse_neighbor_detail_process(raw: str) -> ParseResult:
    """Parse `show ip ospf N neighbor detail`; a missing process is a whole-cell part."""
    if _no_process(raw):
        return _missing_process()
    return parse_neighbor_detail(raw)


def parse_interface_process(raw: str) -> ParseResult:
    """Parse `show ip ospf N interface`; a missing process is a whole-cell part."""
    if _no_process(raw):
        return _missing_process()
    return parse_interface(raw)


def parse_neighbor_detail(raw: str) -> ParseResult:
    """Parse `show ip ospf neighbor detail` into records keyed `<router id>/<interface>`.

    One router seen on two interfaces is two adjacencies (parallel links) and two
    records. The same router seen twice on one interface is refused. Empty output
    is the device's own rendering of zero neighbors and returns an empty mapping.
    Every block must carry each required line once and end on the retransmission
    scan time line, or on the one link state retransmission line that may follow
    it, so a cut tail is refused, not skipped. The key domain is
    `ospf_fields.is_neighbor_key`.
    """
    neighbors: dict[str, dict] = {}
    parts = []
    for start, lines in _blocks(raw, _N_START, indented_start=False, where=_NEIGHBOR_WHERE):
        key, record, found = _neighbor(start, lines)
        if key in neighbors:
            raise f.duplicate_neighbor(record["router_id"], record["interface"],
                                       _NEIGHBOR_WHERE)
        neighbors[key] = record
        parts.extend(found)
    return f.result(neighbors, parts)


def parse_interface(raw: str) -> ParseResult:
    """Parse `show ip ospf interface` into records keyed by interface name.

    Each block must end on the suppress hello line (a LOOPBACK block on the stub
    host line), and its adjacent neighbor list must hold exactly the adjacent
    count the block states. That list is the completeness data for the neighbor
    read: every router id in it should have a neighbor record on the same
    interface. The key domain is `ospf_fields.is_interface_key`.
    """
    interfaces: dict[str, dict] = {}
    parts = []
    for start, lines in _blocks(raw, _I_START, indented_start=True, where=_INTERFACE_WHERE):
        record, found = _interface(start, lines)
        if record["interface"] in interfaces:
            raise PackError(f"{_INTERFACE_WHERE}: duplicate interface {record['interface']}")
        interfaces[record["interface"]] = record
        parts.extend(found)
    return f.result(interfaces, parts)


def _blocks(raw, start_pattern, *, indented_start, where):
    """Split output into (start match, body lines) blocks.

    Neighbor detail indents its block start by one space on the device (the
    committed FULL fixture lost that space), so starts match on stripped text.
    Interface blocks start in column zero and their body is indented.
    """
    if not isinstance(raw, str):
        raise PackError(f"{where}: the output is not text")
    blocks: list[tuple[re.Match, list[str]]] = []
    for line in raw.splitlines():
        text = line.strip()
        if not text:
            continue
        starts_block = not line[:1].isspace() if indented_start else True
        match = start_pattern.fullmatch(text) if starts_block else None
        if match is not None:
            blocks.append((match, []))
        elif indented_start and starts_block:
            raise PackError(f"{where}: unrecognized line (type {type(text).__name__})")
        elif not blocks:
            raise PackError(f"{where}: text before the first block (type {type(text).__name__})")
        else:
            blocks[-1][1].append(text)
    return blocks


def _claimed(lines, claim: _Claim) -> list[re.Match | _Broken]:
    """Return every line that opens with the claim's prefix, read or broken."""
    found: list[re.Match | _Broken] = []
    for text in lines:
        if claim.prefix.match(text) is None:
            continue
        match = None if claim.grammar is None else claim.grammar.fullmatch(text)
        if match is not None:
            found.append(match)
            continue
        head = None if claim.grammar is None else claim.grammar.match(text)
        found.append(_Broken(claim, text, None if head is None else text[head.end():]))
    return found


def _read(lines, claim: _Claim, where) -> list[re.Match]:
    """Return the matches of every line that opens with the claim's prefix.

    A line that opens with the prefix but breaks the grammar is refused by name,
    so it can neither vanish beside a well-formed copy nor pass for a missing line.
    """
    found = _claimed(lines, claim)
    for item in found:
        if isinstance(item, _Broken):
            raise item.refusal(where)
    return found


def _screen(lines, claims, where) -> None:
    """Refuse the block if a line whose damage is structural breaks its grammar.

    A broken line that may be a part is left to `_one` or the adjacency reader,
    which see whether it stands alone.
    """
    for claim in claims:
        if claim.fields is None:
            _read(lines, claim, where)


def _one(lines, claim: _Claim, where, record: f.Record | None = None, *, required=True):
    """Return the one line of a claim, None when an optional line is absent.

    A broken line that is the only copy, of a claim that names its fields, is an
    unreadable part on `record` and returns UNREAD. A broken line beside another
    copy is refused by name: the device printed the line twice, and neither copy
    can be chosen.
    """
    found = _claimed(lines, claim)
    broken = [item for item in found if isinstance(item, _Broken)]
    if broken and (len(found) > 1 or claim.fields is None or record is None):
        raise broken[0].refusal(where)
    if len(found) > 1:
        raise PackError(f"{where} repeats the {claim.name} line")
    if not found:
        if required:
            raise PackError(f"{where} has no {claim.name} line")
        return None
    if broken:
        return broken[0].unread(record)
    return found[0]


def _tail(lines, pattern, where, trailer=None):
    """Require the block to end on its last line, optionally followed by one trailer line.

    A cut between the last line and a trailer the device would have printed is not
    visible, as a cut between two whole blocks is not.
    """
    body = lines
    if trailer is not None and lines and trailer.fullmatch(lines[-1]) is not None:
        body = lines[:-1]
    if trailer is not None and sum(trailer.fullmatch(line) is not None for line in body):
        raise PackError(f"{where} has a trailer line before its last line")
    if not body or pattern.fullmatch(body[-1]) is None:
        raise PackError(f"{where} is truncated: the block does not end on its last line")
    if sum(pattern.fullmatch(line) is not None for line in body) != 1:
        raise PackError(f"{where} repeats its last line")


def _neighbor(start: re.Match, lines: list[str]) -> tuple[str, dict, list]:
    router_id = f.ipv4(start["router_id"], _NEIGHBOR_WHERE, "neighbor router id")
    where = f"{_NEIGHBOR_WHERE} neighbor {router_id}"
    address = f.ipv4(start["address"], where, "interface address")
    _tail(lines, _N_TAIL, where, _N_TRAILER)
    _screen(lines, _N_LINES, where)
    located = _one(lines, _N_AREA_LINE, where)
    key = f.neighbor_key(router_id, located["interface"])
    record = f.Record(key)
    status = _one(lines, _N_STATE_LINE, where, record)
    roles = _one(lines, _N_ROLES_LINE, where, record)
    up = _one(lines, _N_UP_LINE, where, record)

    state = raw_state = priority = changes = f.UNREAD
    if status is not f.UNREAD:
        raw_state, priority, changes = (status["state"], int(status["priority"]),
                                        int(status["changes"]))
        state = record.state(raw_state, where)
    dr = bdr = role = raw_role = f.UNREAD
    if roles is not f.UNREAD:
        dr = f.ipv4(roles["dr"], where, "DR address")
        bdr = f.ipv4(roles["bdr"], where, "BDR address")
        role, raw_role = _neighbor_role(address, dr, bdr), roles.group(0)
    uptime = f.UNREAD if up is f.UNREAD else _uptime(up, state == "FULL", record)
    values = record.values({
        "router_id": router_id,
        "interface": located["interface"],
        "address": address,
        "area": f.area(located["area"], where),
        "raw_area": located["area"],
        "state": state,
        "raw_state": raw_state,
        "neighbor_role": role,
        "raw_role": raw_role,
        "priority": priority,
        "dr_address": dr,
        "bdr_address": bdr,
        "uptime": uptime,
        "state_changes": changes,
    }, where)
    return key, values, record.parts


def _neighbor_role(address: str, dr: str, bdr: str) -> str | None:
    """Derive the neighbor's role from the segment's DR and BDR interface addresses.

    IOS prints no role word in the detail block. With no DR on the segment
    (point-to-point, or before election) the role is not determined and is None,
    which selects the strict FULL expectation, never the 2-Way allowance.
    """
    return f.elected_role(address, dr, bdr)


# Certification evidence for the grains: OSPFv2 `ios_ospf_neighbor_detail_full.txt`
# and the OSPFv3 `ios_ospfv3_neighbor_detail.txt` (00:00:42) for grain 1; OSPFv2
# `ios_ospf_neighbor_detail_1d.txt` and `_4d.txt` for grain 3600. No OSPFv3 capture
# prints the NdHHh form yet; OSPFv3 prints the uptime line as OSPFv2 does.
UPTIME = c.WitnessSource(
    "uptime", c.WitnessKind.DURATION, "ios_duration",
    certified=(
        c.Certified(1, 0, 86400, None, "neighbor_up_duration"),
        c.Certified(3600, 86400, 604800, None, "neighbor_up_duration"),
    ),
    resets_on=("local process rebuild", "device reload"),
    resets_on_leaving=False,
)


def _uptime(up: re.Match, full: bool, record: f.Record):
    """Read record age. Its range certifies incarnation, independently of state."""
    seconds, grain, _never = ios_duration(up["uptime"])
    if seconds is None:
        return _Broken(_N_UP_LINE, up.group(0), None).unread(record)
    age = {"seconds": seconds, "granularity_seconds": grain,
           "semantics": "neighbor_up_duration", "basis": UPTIME.basis,
           "transition_epoch": None}
    age["certified"] = UPTIME.entry_for(age, {}) is not None
    return age


def _interface(start: re.Match, lines: list[str]) -> tuple[dict, list]:
    name = start["interface"]
    where = f"{_INTERFACE_WHERE} interface {name}"
    record = f.Record(name)
    header = {
        "interface": name,
        "line_status": record.word(start["status"], _LINE_STATUS, where, "line status",
                                   ("line_status",), _LINE_STATUS_CLOSES),
        "line_protocol": record.word(start["protocol"], _LINE_PROTOCOL, where, "line protocol",
                                     ("line_protocol",), _LINE_PROTOCOL_CLOSES),
    }
    process = _one(lines, _I_PROCESS_LINE, where, record)
    if process is f.UNREAD:
        return _unshaped(record, header, None, lines, where)
    raw_network = process["network_type"]
    network = record.word(raw_network, _NETWORK_TYPES, where, "network type",
                          ("network_type", *_SHAPED), {raw_network: (
                              f"a capture of an OSPF interface of network type (type {type(raw_network).__name__}), "
                              "which adds the word to the word table and certifies its block "
                              "shape")})
    if network is f.UNREAD:
        return _unshaped(record, header, process, lines, where)
    if raw_network == _LOOPBACK:
        return _loopback(record, header, lines, process, where)
    _tail(lines, _I_TAIL, where)
    _screen(lines, _I_LINES, where)
    addressed = _one(lines, _I_ADDRESS_LINE, where, record)
    status = _one(lines, _I_STATE_LINE, where, record)
    counts = _one(lines, _I_COUNTS_LINE, where)
    dr = _one(lines, _I_DR_LINE, where, record, required=False)
    bdr = _one(lines, _I_BDR_LINE, where, record, required=False)
    hello_due = _one(lines, _I_HELLO_DUE_LINE, where, record, required=False)

    passive = _one(lines, _I_PASSIVE_LINE, where, record, required=False)
    if passive is not None and hello_due is not None:
        raise PackError('OSPF interface has both passive and running hello markers')
    listed = _claimed(lines, _I_ADJACENT_LINE)
    neighbor_count, adjacent_count = int(counts["count"]), int(counts["adjacent"])
    if len(listed) != adjacent_count or adjacent_count > neighbor_count:
        broken = next((item for item in listed if isinstance(item, _Broken)), None)
        if broken is not None:
            raise broken.refusal(where)
        raise PackError(
            f"{where} lists {len(listed)} adjacent neighbors against a stated "
            f"adjacent count of {adjacent_count} of {neighbor_count}"
        )
    readable = []
    for item in listed:
        if isinstance(item, _Broken):
            item.unread(record)
        else:
            readable.append(item)
    adjacent = tuple(f.ipv4(match["router_id"], where, "adjacent neighbor router id")
                     for match in readable)
    if len(set(adjacent)) != len(adjacent):
        raise PackError(f"{where} lists an adjacent neighbor twice")

    local_role = raw_local_state = priority = f.UNREAD
    if status is not f.UNREAD:
        raw_local_state, priority = status["state"], int(status["priority"])
        local_role = record.word(raw_local_state, _LOCAL_ROLES, where, "interface state",
                                 ("local_role",))
    router_id = f.ipv4(process["router_id"], where, "router id")
    dr_id = _elected(dr, where, "DR")
    bdr_id = _elected(bdr, where, "BDR")
    if f.UNREAD not in (local_role, dr_id, bdr_id):
        f.check_role(local_role, router_id, dr_id, bdr_id, where, f"State {raw_local_state}")
    if f.UNREAD not in (dr_id, bdr_id):
        _check_adjacent_roles(readable, dr_id, bdr_id, where, record)
    values = record.values({
        **header,
        **_common(addressed, process, where),
        "local_role": local_role,
        "raw_local_state": raw_local_state,
        "network_type": network,
        "passive": f.UNREAD if f.UNREAD in (hello_due, passive) else True if passive is not None else _passive(hello_due),
        "priority": priority,
        "dr_router_id": dr_id,
        "bdr_router_id": bdr_id,
        "neighbor_count": neighbor_count,
        "adjacent_count": adjacent_count,
        "adjacent_neighbors": adjacent,
    }, where)
    return values, record.parts


def _elected(line, where: str, label: str):
    """Read one elected router line: its id, None when the line is absent, or UNREAD."""
    if line is None or line is f.UNREAD:
        return line
    f.ipv4(line["address"], where, f"{label} interface address")
    return f.ipv4(line["router_id"], where, f"{label} id")


def _check_adjacent_roles(listed, dr_id, bdr_id, where, record: f.Record) -> None:
    """Read the role each adjacency line prints and refuse one the DR lines deny.

    The role in parentheses is device text like any other, so it is read, not
    dropped: a word no capture shows makes the adjacency list an unreadable part,
    and a DR or BDR role that names a router other than the elected one is refused.
    """
    elected = {"DR": dr_id, "BDR": bdr_id}
    for match in listed:
        role = record.word(match["role"], _ADJACENT_ROLES, where, "adjacent neighbor role",
                           ("adjacent_neighbors",))
        if role is not f.UNREAD and match["router_id"] != elected[role]:
            raise PackError(
                f"{where} lists {match['router_id']} as {match['role']} but the "
                f"{role} is {elected[role]}"
            )


def _unshaped(record: f.Record, header: dict, process: re.Match | None, lines: list[str],
              where: str) -> tuple[dict, list]:
    """Read a block whose network type is not read: its header and process line only.

    The network type selects the block's shape (its lines, its required lines and
    its last line), and no capture shows the shape of an unread type. The body is
    therefore not read, and the part already names every field it governs. The
    block is still bounded by the next header, and a damaged header inside it is
    still refused, because that would hide a record.
    """
    _read(lines, _I_START_LINE, where)
    values = dict.fromkeys(_I_PROCESS_LINE.fields, f.UNREAD)
    if process is not None:
        values.update({
            "process": process["process"],
            "router_id": f.ipv4(process["router_id"], where, "router id"),
            "raw_network_type": process["network_type"],
            "cost": int(process["cost"]),
        })
    return record.values({**header, **values}, where), record.parts


def _loopback(record: f.Record, header: dict, lines: list[str], process: re.Match,
              where: str) -> tuple[dict, list]:
    """Read a LOOPBACK block, which ends on the stub host line and prints no state.

    The device prints no role, priority, DR, neighbor count or hello timer for a
    loopback, so those fields are None: not read, never guessed. A LOOPBACK block
    that prints any of them is a shape no capture shows and is refused.
    """
    _tail(lines, _I_LOOPBACK_TAIL, where)
    for claim in _NOT_IN_LOOPBACK:
        if any(claim.prefix.match(line) for line in lines):
            raise PackError(f"{where} is a LOOPBACK block with a {claim.name} line")
    _screen(lines, _I_LINES, where)
    addressed = _one(lines, _I_ADDRESS_LINE, where, record)
    values = record.values({
        **header,
        **_common(addressed, process, where),
        "local_role": None,
        "raw_local_state": None,
        "network_type": "loopback",
        "passive": None,
        "priority": None,
        "dr_router_id": None,
        "bdr_router_id": None,
        "neighbor_count": None,
        "adjacent_count": None,
        "adjacent_neighbors": None,
    }, where)
    return values, record.parts


def _common(addressed, process: re.Match, where: str) -> dict:
    address = dict.fromkeys(("area", "raw_area", "address", "prefix_length"), f.UNREAD)
    if addressed is not f.UNREAD:
        address = {
            "area": f.area(addressed["area"], where),
            "raw_area": addressed["area"],
            "address": f.ipv4(addressed["address"], where, "interface address"),
            "prefix_length": int(addressed["length"]),
        }
    return {
        **address,
        "process": process["process"],
        "router_id": f.ipv4(process["router_id"], where, "router id"),
        "raw_network_type": process["network_type"],
        "cost": int(process["cost"]),
    }


def _passive(hello_due: re.Match | None) -> bool | None:
    """Read passive from the hello timer line.

    An interface that sends hellos prints when the next one is due, and that line
    is captured: it means not passive. Only the captured hh:mm:ss timer counts;
    the read refuses any other rendering before this runs. The explicit passive
    marker is handled by the caller. Without either marker the value is unknown.
    """
    return False if hello_due is not None else None


# OSPFv3 (`show ipv6 ospf ...`). The block bodies share most lines with OSPFv2;
# the differences are named on each claim below.
_V3_NEIGHBOR_WHERE = f"{PLATFORM.pack_name} {f.NEIGHBOR_READ}"
_V3_INTERFACE_WHERE = f"{PLATFORM.pack_name} {f.INTERFACE_READ}"
_V3_EMPTY = "empty output: IOS prints nothing for a missing OSPFv3 process"
_V3_HEADER = re.compile(r"OSPFv3 Router with ID \((?P<router_id>[^()\s]+)\) \(Process ID (?P<process>\d+)\)")
_N3_START = re.compile(r"Neighbor (?P<router_id>\S+)")
_N3_LINK = re.compile(
    r"Neighbor: interface-id \d+, link-local address (?P<address>[^\s,]+)"
)
# The start line has no interface address, and a body line opens `Neighbor:`.
_N3_START_LINE = _claim("neighbor start", r"Neighbor\b(?! priority\b| is up\b|:)", None)
_N3_LINK_LINE = _claim("neighbor link-local address", r"Neighbor:", _N3_LINK, ("address",))
_V3_HEADER_LINE = _claim("OSPFv3 process header", r"OSPFv3\b", None)
_N3_LINES = (
    _N3_START_LINE, _N3_LINK_LINE, _N_AREA_LINE, _N_STATE_LINE, _N_ROLES_LINE, _N_UP_LINE,
    _V3_HEADER_LINE,
    _claim("retransmission scan time", r"Last retransmission scan time\b", _N_TAIL),
    _claim("link state retransmission", r"Link State retransmission\b", _N_TRAILER),
)

_I3_LINK = re.compile(
    r"Link Local Address (?P<address>[^\s,]+), Interface ID \d+ \(ios-if-index\)"
)
_I3_AREA = re.compile(
    r"Area (?P<area>[^\s,]+), Process ID (?P<process>\d+), Instance ID \d+, "
    r"Router ID (?P<router_id>\S+)"
)
_I3_NETWORK = re.compile(r"Network Type (?P<network_type>\S+), Cost: (?P<cost>\d+)")
_I3_DR = re.compile(
    r"Designated Router \(ID\) (?P<router_id>\S+), local address (?P<address>[^\s,]+)"
)
_I3_BDR = re.compile(
    r"Backup Designated router \(ID\) (?P<router_id>\S+), local address (?P<address>[^\s,]+)"
)
# The fields the network type governs. The area and process line is read in every
# block, because it places the record in its cell.
_SHAPED_V3 = (
    "address", "local_role", "raw_local_state", "priority", "dr_router_id", "bdr_router_id",
    "neighbor_count", "adjacent_count", "adjacent_neighbors",
)
_I3_LINK_LINE = _claim("link local address", r"Link Local Address\b", _I3_LINK, ("address",))
# The area and process line carries the process id that places the record in its
# cell, so a damaged copy refuses the read rather than leaving a record unplaced.
_I3_AREA_LINE = _claim("area and process", r"Area\b", _I3_AREA)
_I3_NETWORK_LINE = _claim("network type and cost", r"Network Type\b", _I3_NETWORK,
                          ("network_type", "raw_network_type", "cost", *_SHAPED_V3))
_I3_DR_LINE = _claim("designated router", r"Designated Router\b", _I3_DR,
                     ("dr_router_id", "local_role", "adjacent_neighbors"))
_I3_BDR_LINE = _claim("backup designated router", r"Backup Designated router\b", _I3_BDR,
                      ("bdr_router_id", "local_role", "adjacent_neighbors"))
# OSPFv2 lines never belong in an OSPFv3 block.
_I3_FOREIGN = (
    _claim("internet address", r"Internet Address\b", None),
    _claim("process and router id", r"Process ID\b", None),
)
_I3_LINES = (
    _I_START_LINE, _I3_LINK_LINE, _I3_AREA_LINE, _I3_NETWORK_LINE, _I_STATE_LINE, _I3_DR_LINE,
    _I3_BDR_LINE, _I_COUNTS_LINE, _I_ADJACENT_LINE, _I_TAIL_LINE, _I_PASSIVE_LINE, _I_HELLO_DUE_LINE, *_I3_FOREIGN,
)
_NETWORK_TYPES_V3 = {"BROADCAST": "broadcast"}


def _v3_empty() -> ParseResult:
    return ParseResult({}, (c.Unreadable("", None, "cell_not_readable", _V3_EMPTY,
                                         "an OSPFv3 process read (capture O5c), which decides presence"),))


def parse_neighbor_detail_v3(raw: str, *, process: str = "1") -> ParseResult:
    """Parse `show ipv6 ospf neighbor detail` for the OSPFv3 process `process`.

    The output opens with one header, `OSPFv3 Router with ID (<id>) (Process ID N)`,
    whose process id must equal the cell's, or the read is refused: the command
    names no process. A second header (a second process, no capture shows it) is
    refused. The block grammar is the OSPFv2 one with three differences: the start
    line is `Neighbor <router id>` with no address, the neighbor's address is the
    link-local address on its own `Neighbor:` line, and DR and BDR are router ids,
    so the neighbor's role is derived from its router id. Records are keyed
    `<router id>/<interface>`.

    Empty output is what IOS prints when no OSPFv3 process runs (capture), not zero
    neighbors, so it is the whole-cell part cell_not_readable: no OSPFv3 process
    read exists yet to decide presence. A header with no block after it reads as
    zero neighbors; no capture shows that shape.
    """
    lines = _v3_lines(raw, _V3_NEIGHBOR_WHERE)
    if lines is None:
        return _v3_empty()
    header, body = _v3_header(lines, _V3_NEIGHBOR_WHERE)
    if header["process"] != process:
        raise PackError(f"{_V3_NEIGHBOR_WHERE}: the OSPFv3 process id differs from the cell process {process}")
    f.ipv4(header["router_id"], _V3_NEIGHBOR_WHERE, "router id")
    found: dict[str, dict] = {}
    parts = []
    for start, block in _blocks("\n".join(body), _N3_START, indented_start=False, where=_V3_NEIGHBOR_WHERE):
        key, record, unread = _neighbor_v3(start, block)
        if key in found:
            raise f.duplicate_neighbor(record["router_id"], record["interface"], _V3_NEIGHBOR_WHERE)
        found[key] = record
        parts.extend(unread)
    return f.result(found, parts)


def parse_interface_v3(raw: str) -> ParseResult:
    """Parse `show ipv6 ospf interface` into records keyed by interface name.

    Each block prints `Area A, Process ID N, Instance ID I, Router ID R`; the record
    carries the process id, and the decoder drops records of another process. The
    address is the link-local address; OSPFv3 prints no prefix length, so it is
    None. DR and BDR lines name router ids with the elected router's link-local
    address. Only the BROADCAST network type is captured; any other type reads
    only the block's identity, as on OSPFv2. O5e supplies the passive-interface marker.

    Empty output is the whole-cell part cell_not_readable, as for the neighbor read.
    """
    lines = _v3_lines(raw, _V3_INTERFACE_WHERE)
    if lines is None:
        return _v3_empty()
    interfaces: dict[str, dict] = {}
    parts = []
    for start, block in _blocks("\n".join(lines), _I_START, indented_start=True, where=_V3_INTERFACE_WHERE):
        record, unread = _interface_v3(start, block)
        if record["interface"] in interfaces:
            raise PackError(f"{_V3_INTERFACE_WHERE}: duplicate interface {record['interface']}")
        interfaces[record["interface"]] = record
        parts.extend(unread)
    return f.result(interfaces, parts)


def _v3_lines(raw, where):
    """Return the output's lines, or None for the empty output of a missing process."""
    if not isinstance(raw, str):
        raise PackError(f"{where}: the output is not text")
    if not raw.strip():
        return None
    return raw.splitlines()


def _v3_header(lines, where) -> tuple[re.Match, list[str]]:
    """Return the one process header, which opens the output, and the lines after it."""
    index = next(number for number, line in enumerate(lines) if line.strip())
    first = lines[index].strip()
    if _V3_HEADER_LINE.prefix.match(first) is None:
        raise PackError(f"{where} has no OSPFv3 process header")
    body = lines[index + 1:]
    if any(_V3_HEADER_LINE.prefix.match(line.strip()) for line in body):
        raise PackError(f"{where} prints more than one OSPFv3 process header")
    header = _V3_HEADER.fullmatch(first)
    if header is None:
        raise PackError(f"{where} has a malformed OSPFv3 process header (type {type(first).__name__})")
    return header, body


def _neighbor_v3(start: re.Match, lines: list[str]) -> tuple[str, dict, list]:
    router_id = f.ipv4(start["router_id"], _V3_NEIGHBOR_WHERE, "neighbor router id")
    where = f"{_V3_NEIGHBOR_WHERE} neighbor {router_id}"
    _tail(lines, _N_TAIL, where, trailer=_N_TRAILER)
    _screen(lines, _N3_LINES, where)
    located = _one(lines, _N_AREA_LINE, where)
    key = f.neighbor_key(router_id, located["interface"])
    record = f.Record(key)
    link = _one(lines, _N3_LINK_LINE, where, record)
    status = _one(lines, _N_STATE_LINE, where, record)
    roles = _one(lines, _N_ROLES_LINE, where, record)
    up = _one(lines, _N_UP_LINE, where, record)

    address = f.UNREAD if link is f.UNREAD else f.link_local(link["address"], where, "link-local address")
    state = raw_state = priority = changes = f.UNREAD
    if status is not f.UNREAD:
        raw_state, priority, changes = status["state"], int(status["priority"]), int(status["changes"])
        state = record.state(raw_state, where)
    dr = bdr = role = raw_role = f.UNREAD
    if roles is not f.UNREAD:
        dr = f.ipv4(roles["dr"], where, "DR router id")
        bdr = f.ipv4(roles["bdr"], where, "BDR router id")
        role, raw_role = f.elected_role(router_id, dr, bdr), roles.group(0)
    uptime = f.UNREAD if up is f.UNREAD else _uptime(up, state == "FULL", record)
    values = record.values({
        "router_id": router_id,
        "interface": located["interface"],
        "address": address,
        "area": f.area(located["area"], where),
        "raw_area": located["area"],
        "state": state,
        "raw_state": raw_state,
        "neighbor_role": role,
        "raw_role": raw_role,
        "priority": priority,
        "dr_address": dr,
        "bdr_address": bdr,
        "uptime": uptime,
        "state_changes": changes,
    }, where)
    return key, values, record.parts


def _interface_v3(start: re.Match, lines: list[str]) -> tuple[dict, list]:
    name = start["interface"]
    where = f"{_V3_INTERFACE_WHERE} interface {name}"
    record = f.Record(name)
    _screen(lines, (_I_START_LINE, *_I3_FOREIGN), where)
    placed = _one(lines, _I3_AREA_LINE, where)
    identity = {
        "interface": name,
        "line_status": record.word(start["status"], _LINE_STATUS, where, "line status",
                                   ("line_status",), _LINE_STATUS_CLOSES),
        "line_protocol": record.word(start["protocol"], _LINE_PROTOCOL, where, "line protocol",
                                     ("line_protocol",), _LINE_PROTOCOL_CLOSES),
        "area": f.area(placed["area"], where),
        "raw_area": placed["area"],
        "process": placed["process"],
        "router_id": f.ipv4(placed["router_id"], where, "router id"),
        "prefix_length": None,
        "passive": None,
    }
    network = _one(lines, _I3_NETWORK_LINE, where, record)
    shaped = dict.fromkeys(_I3_NETWORK_LINE.fields, f.UNREAD)
    if network is f.UNREAD:
        return record.values({**identity, **shaped}, where), record.parts
    raw_network = network["network_type"]
    word = record.word(raw_network, _NETWORK_TYPES_V3, where, "network type",
                       ("network_type", *_SHAPED_V3), {raw_network: (
                           f"a capture of an OSPFv3 interface of network type (type {type(raw_network).__name__}), "
                           "which adds the word to the word table and certifies its block shape")})
    if word is f.UNREAD:
        shaped.update(raw_network_type=raw_network, cost=int(network["cost"]))
        return record.values({**identity, **shaped}, where), record.parts
    _tail(lines, _I_TAIL, where)
    _screen(lines, _I3_LINES, where)
    passive = _one(lines, _I_PASSIVE_LINE, where, record, required=False)
    hello_due = _one(lines, _I_HELLO_DUE_LINE, where, record, required=False)
    if passive is not None and hello_due is not None:
        raise PackError('OSPFv3 interface has both passive and running hello markers')
    identity["passive"] = f.UNREAD if f.UNREAD in (passive, hello_due) else True if passive is not None else _passive(hello_due)
    link = _one(lines, _I3_LINK_LINE, where, record)
    status = _one(lines, _I_STATE_LINE, where, record)
    counts = _one(lines, _I_COUNTS_LINE, where)
    dr = _one(lines, _I3_DR_LINE, where, record, required=False)
    bdr = _one(lines, _I3_BDR_LINE, where, record, required=False)
    adjacent, neighbor_count, adjacent_count, readable = _adjacent_v3(lines, counts, where, record)

    local_role = raw_local_state = priority = f.UNREAD
    if status is not f.UNREAD:
        raw_local_state, priority = status["state"], int(status["priority"])
        local_role = record.word(raw_local_state, _LOCAL_ROLES, where, "interface state", ("local_role",))
    dr_id = _elected_v3(dr, where, "DR")
    bdr_id = _elected_v3(bdr, where, "BDR")
    if f.UNREAD not in (local_role, dr_id, bdr_id):
        f.check_role(local_role, identity["router_id"], dr_id, bdr_id, where, f"State {raw_local_state}")
    if f.UNREAD not in (dr_id, bdr_id):
        _check_adjacent_roles(readable, dr_id, bdr_id, where, record)
    return record.values({
        **identity,
        "address": f.UNREAD if link is f.UNREAD else f.link_local(link["address"], where, "link local address"),
        "raw_network_type": raw_network,
        "cost": int(network["cost"]),
        "network_type": word,
        "local_role": local_role,
        "raw_local_state": raw_local_state,
        "priority": priority,
        "dr_router_id": dr_id,
        "bdr_router_id": bdr_id,
        "neighbor_count": neighbor_count,
        "adjacent_count": adjacent_count,
        "adjacent_neighbors": adjacent,
    }, where), record.parts


def _adjacent_v3(lines, counts, where, record: f.Record):
    """Read the adjacency list against the stated counts, as the OSPFv2 block does."""
    listed = _claimed(lines, _I_ADJACENT_LINE)
    neighbor_count, adjacent_count = int(counts["count"]), int(counts["adjacent"])
    if len(listed) != adjacent_count or adjacent_count > neighbor_count:
        broken = next((item for item in listed if isinstance(item, _Broken)), None)
        if broken is not None:
            raise broken.refusal(where)
        raise PackError(f"{where} lists {len(listed)} adjacent neighbors against a stated "
                        f"adjacent count of {adjacent_count} of {neighbor_count}")
    readable = []
    for item in listed:
        if isinstance(item, _Broken):
            item.unread(record)
        else:
            readable.append(item)
    adjacent = tuple(f.ipv4(match["router_id"], where, "adjacent neighbor router id") for match in readable)
    if len(set(adjacent)) != len(adjacent):
        raise PackError(f"{where} lists an adjacent neighbor twice")
    return adjacent, neighbor_count, adjacent_count, readable


def _elected_v3(line, where: str, label: str):
    """Read one OSPFv3 elected router line: its router id, None when absent, or UNREAD."""
    if line is None or line is f.UNREAD:
        return line
    f.link_local(line["address"], where, f"{label} local address")
    return f.ipv4(line["router_id"], where, f"{label} id")


def parse_process(raw: str, *, vrf: str = 'default', process: str = '1') -> ParseResult:
    """Read an enumerated process, keeping other process and VRF blocks separate."""
    return _parse_process(raw, vrf=vrf, process=process)


def parse_process_any(raw: str) -> ParseResult:
    """Parse the one block of `show ip ospf N` and return its printed VRF and process id.

    The decoder compares that identity with the cell; a missing process is absence.
    """
    if _no_process(raw):
        return f.result({}, ())
    return _parse_process(raw, vrf=None, process=None)


def parse_process_v3(raw: str) -> ParseResult:
    """Read the default IPv6 OSPF process from the O5c command."""
    return _parse_process(raw, vrf="default", process="1", protocol="ospfv3")


def _parse_process(raw, *, vrf, process, protocol="ospf"):
    if not isinstance(raw, str):
        raise PackError('OSPF process output must be text')
    header = re.compile(rf'Routing Process "{protocol} (?P<process>\d+)" with ID (?P<router_id>\S+)')
    blocks, current = [], None
    for line in raw.splitlines():
        text = line.strip()
        if not text:
            continue
        if text.startswith('Routing Process'):
            found = header.fullmatch(text)
            if found is None:
                raise PackError('OSPF process has a malformed header')
            current = (found, [])
            blocks.append(current)
        elif current is None:
            raise PackError('OSPF process has text before its header')
        else:
            current[1].append(text)
    if process is None and len(blocks) > 1:
        raise PackError('OSPF process output must contain exactly one process block')
    records, parts, seen = {}, [], set()
    for found, lines in blocks:
        vrf_lines = [line for line in lines if line.startswith('Connected to MPLS VPN Superbackbone')]
        if len(vrf_lines) > 1:
            raise PackError('OSPF process repeats its VRF')
        block_vrf = 'default'
        if vrf_lines:
            match = re.fullmatch(r'Connected to MPLS VPN Superbackbone, VRF (\S+)', vrf_lines[0])
            if match is None:
                raise PackError('OSPF process has a malformed VRF')
            block_vrf = match[1]
        identity = (block_vrf, found['process'])
        if identity in seen:
            raise PackError('OSPF process is listed twice')
        seen.add(identity)
        if process is not None and identity != (vrf, process):
            continue
        record = f.Record('process')
        router_id = f.ipv4(found['router_id'], 'OSPF process', 'router id')
        counts = [line for line in lines if line.startswith('Number of areas in this router')]
        if len(counts) != 1:
            raise PackError('OSPF process lacks a single area count')
        count = re.fullmatch(r'Number of areas in this router is (\d+)\. (\d+) normal (\d+) stub (\d+) nssa', counts[0])
        if count is None or int(count[1]) != sum(int(count[n]) for n in (2, 3, 4)):
            raise PackError('OSPF process has an invalid area count')
        areas = []
        for line in lines:
            if not line.startswith('Area ') or line.startswith(('Area has ', 'Area ranges ')):
                continue
            match = re.fullmatch(r'Area (?:BACKBONE\((\S+)\)|(\S+))', line)
            if match is None:
                record.add(('areas',), f.UNPLACEABLE_LINE, 'unreadable OSPF area header',
                           'a capture of this area header')
                continue
            areas.append(f.area(match[1] or match[2], 'OSPF process'))
        if len(set(areas)) != len(areas):
            raise PackError('OSPF process repeats an area')
        if 'areas' not in record.unread and len(areas) != int(count[1]):
            raise PackError('OSPF process area count disagrees with its area list')
        records['process'] = record.values({'router_id': router_id, 'areas': sorted(areas)}, 'OSPF process')
        if process is None:
            records.update(vrf=block_vrf, process_id=found['process'])
        parts.extend(record.parts)
    return f.result(records, parts)


from functools import partial

from ansible_collections.converg.verify.plugins.plugin_utils.categories import ospf

OSPFV3_CELL = c.Cell.from_dict({'vrf': 'default', 'protocol': 'ospfv3', 'process': '1'})
READS = (
    c.Read(f.INTERFACE_READ, ospf.CELL, 'show ip ospf interface', parse_interface,
           True, enumerates=True, key_domain=f.ospf_key, schema=partial(f.schema, f.INTERFACE_READ)),
    c.Read(f.NEIGHBOR_READ, ospf.CELL, 'show ip ospf neighbor detail', parse_neighbor_detail,
           True, ('uptime',), availability_reason='no_certified_age_witness', enumerates=True,
           key_domain=f.ospf_key, schema=partial(f.schema, f.NEIGHBOR_READ)),
    c.Read(f.PROCESS_READ, ospf.CELL, 'show ip ospf', parse_process,
           True, enumerates=True, key_domain=f.ospf_key, schema=partial(f.schema, f.PROCESS_READ)),
    c.Read(f.INTERFACE_READ, f.TEMPLATE_CELL, 'show ip ospf {process} interface', parse_interface_process,
           True, enumerates=True,
           parameters=('vrf', 'process'), domains={'vrf': f.vrf_parameter, 'process': f.process_parameter},
           key_domain=f.ospf_key, schema=partial(f.schema, f.INTERFACE_READ)),
    c.Read(f.NEIGHBOR_READ, f.TEMPLATE_CELL, 'show ip ospf {process} neighbor detail', parse_neighbor_detail_process,
           True, ('uptime',), availability_reason='no_certified_age_witness', enumerates=True,
           parameters=('vrf', 'process'), domains={'vrf': f.vrf_parameter, 'process': f.process_parameter},
           key_domain=f.ospf_key, schema=partial(f.schema, f.NEIGHBOR_READ)),
    c.Read(f.PROCESS_READ, f.TEMPLATE_CELL, 'show ip ospf {process}', parse_process_any,
           True, enumerates=True,
           parameters=('vrf', 'process'), domains={'vrf': f.vrf_parameter, 'process': f.process_parameter},
           key_domain=f.ospf_key, schema=partial(f.schema, f.PROCESS_READ)),
    c.Read(f.PROCESS_READ, OSPFV3_CELL, 'show ipv6 ospf', parse_process_v3,
           True, enumerates=True, key_domain=f.ospf_key, schema=partial(f.schema, f.PROCESS_READ)),
    c.Read(f.INTERFACE_READ, OSPFV3_CELL, 'show ipv6 ospf interface', parse_interface_v3,
           True, enumerates=True, key_domain=f.ospf_key, schema=partial(f.schema, f.INTERFACE_READ)),
    c.Read(f.NEIGHBOR_READ, OSPFV3_CELL, 'show ipv6 ospf neighbor detail', parse_neighbor_detail_v3,
           True, ('uptime',), availability_reason='no_certified_age_witness', enumerates=True,
           key_domain=f.ospf_key, schema=partial(f.schema, f.NEIGHBOR_READ)),
)
ADAPTERS = {adapter.action: adapter for adapter in (
    f.OspfAdapter(PLATFORM.platform, 'ospfv2'),
    f.OspfAdapter(PLATFORM.platform, 'ospf_interfaces'),
    f.OspfAdapter(PLATFORM.platform, 'ospfv3'),
)}
ADMISSIONS = tuple(
    c.Admission(name, 'state' if name == 'adjacency' else name,
                'OSPF operational interface and adjacency fields',
                'tests/unit/fixtures/ios_ospf_interface_dr.txt',
                'OSPF interface and neighbor detail') for name in (*ospf.INTERFACE_FIELDS, 'adjacency'))
ADMISSIONS += tuple(
    c.Admission(name, name, 'Enumerated OSPF process fields',
                'tests/unit/fixtures/ios_ospf_process_default.txt',
                'OSPF process detail') for name in ('router_id', 'areas'))
BINDING = c.Binding('ospf', PLATFORM.platform, READS, ADMISSIONS, ADAPTERS, witnesses=(UPTIME,))
