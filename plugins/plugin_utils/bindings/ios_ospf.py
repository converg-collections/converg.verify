# SPDX-License-Identifier: GPL-3.0-or-later
"""OSPF read parsers for IOS-XE.

Pure functions over command text. Nothing here is registered yet.

Certified shapes, all from IOS-XE 17.06.05 captures in tests/unit/fixtures:
- `show ip ospf neighbor detail`: broadcast-segment neighbors in states FULL,
  2WAY and EXSTART, one router on two interfaces, the uptime line in the
  hh:mm:ss and NdHHh forms, the `Link State retransmission due in` trailer line,
  and the empty output.
- `show ip ospf interface`: broadcast interfaces in states DR, BDR and DROTHER,
  with and without a BDR, and a loopback block (network type LOOPBACK, no state).
Any other block shape is refused with a named reason rather than guessed.
"""
from __future__ import annotations

import re
from collections.abc import Mapping

from ansible_collections.converg.verify.plugins.plugin_utils.age import ios_age
from ansible_collections.converg.verify.plugins.plugin_utils.bindings import ospf_fields as f
from ansible_collections.converg.verify.plugins.plugin_utils.packs.base import PackError
from ansible_collections.converg.verify.plugins.plugin_utils.packs.ios import PLATFORM

_NEIGHBOR_WHERE = f"{PLATFORM.pack_name} {f.NEIGHBOR_READ}"
_INTERFACE_WHERE = f"{PLATFORM.pack_name} {f.INTERFACE_READ}"

_N_START = re.compile(r"Neighbor (?P<router_id>\S+), interface address (?P<address>\S+)")
_N_AREA = re.compile(r"In the area (?P<area>\S+) via interface (?P<interface>\S+)")
_N_STATE = re.compile(
    r"Neighbor priority is (?P<priority>\d+), State is (?P<state>\S+), "
    r"(?P<changes>\d+) state changes?"
)
_N_ROLES = re.compile(r"DR is (?P<dr>\S+) BDR is (?P<bdr>\S+)")
_N_UP = re.compile(r"Neighbor is up for (?P<uptime>\S+)")
_N_TAIL = re.compile(r"Last retransmission scan time is \d+ msec, maximum is \d+ msec")
# Printed after the tail line while a link state retransmission is pending.
_N_TRAILER = re.compile(r"Link State retransmission due in \d+ msec")

_I_START = re.compile(r"(?P<interface>\S+) is (?P<status>.+), line protocol is (?P<protocol>.+)")
_I_ADDRESS = re.compile(
    r"Internet Address (?P<address>\S+)/(?P<length>\d+), Interface ID \d+, Area (?P<area>\S+)"
)
_I_PROCESS = re.compile(
    r"Process ID (?P<process>\d+), Router ID (?P<router_id>\S+), "
    r"Network Type (?P<network_type>\S+), Cost: (?P<cost>\d+)"
)
_I_STATE = re.compile(
    r"Transmit Delay is \d+ sec, State (?P<state>\S+), Priority (?P<priority>\d+)(?:, .*)?"
)
_I_DR = re.compile(r"Designated Router \(ID\) (?P<router_id>\S+), Interface address \S+")
_I_BDR = re.compile(r"Backup Designated router \(ID\) (?P<router_id>\S+), Interface address \S+")
_I_COUNTS = re.compile(
    r"Neighbor Count is (?P<count>\d+), Adjacent neighbor count is (?P<adjacent>\d+)"
)
_I_ADJACENT = re.compile(r"Adjacent with neighbor (?P<router_id>\S+)(?:\s+\(.*\))?")
_I_TAIL = re.compile(r"Suppress hello for \d+ neighbor\(s\)")
_I_LOOPBACK_TAIL = re.compile(r"Loopback interface is treated as a stub Host")
_I_HELLO_DUE = re.compile(r"Hello due in \S+")

# Words are admitted only once a capture shows them, and any other word refuses the
# read by name (UnknownWord). The local role is None only for a loopback block,
# which prints no state line at all.
_LOCAL_ROLES = {"DR": "DR", "BDR": "BDR", "DROTHER": "DROTHER"}
_NETWORK_TYPES = {"BROADCAST": "broadcast", "LOOPBACK": "loopback"}
_LOOPBACK = "LOOPBACK"
# Lines a loopback block never prints. Any of them in a LOOPBACK block is a shape
# no capture shows, so the block is refused.
_NOT_IN_LOOPBACK = (
    ("state and priority", r"Transmit Delay is .*"),
    ("neighbor count", r"Neighbor Count is .*"),
    ("designated router", r"Designated Router .*"),
    ("backup designated router", r"Backup Designated router .*"),
    ("hello due", r"Hello due in .*"),
    ("suppress hello", r"Suppress hello .*"),
)


def parse_neighbor_detail(raw: str) -> Mapping[str, dict]:
    """Parse `show ip ospf neighbor detail` into records keyed `<router id>/<interface>`.

    One router seen on two interfaces is two adjacencies (parallel links) and two
    records. The same router seen twice on one interface is refused. Empty output is the device's own rendering of zero neighbors and returns an
    empty mapping. Every block must carry each required line once and end on the
    retransmission scan time line, or on the one link state retransmission line
    that may follow it, so a cut tail is refused, not skipped.
    """
    neighbors: dict[str, dict] = {}
    for start, lines in _blocks(raw, _N_START, indented_start=False, where=_NEIGHBOR_WHERE):
        record = _neighbor(start, lines)
        key = f.neighbor_key(record["router_id"], record["interface"])
        if key in neighbors:
            raise f.duplicate_neighbor(record["router_id"], record["interface"],
                                       _NEIGHBOR_WHERE)
        neighbors[key] = record
    return neighbors


def parse_interface(raw: str) -> Mapping[str, dict]:
    """Parse `show ip ospf interface` into records keyed by interface name.

    Each block must end on the suppress hello line (a LOOPBACK block on the stub
    host line), and its adjacent neighbor
    list must hold exactly the adjacent count the block states. That list is the
    completeness data for the neighbor read: every router id in it should have a
    neighbor record on the same interface.
    """
    interfaces: dict[str, dict] = {}
    for start, lines in _blocks(raw, _I_START, indented_start=True, where=_INTERFACE_WHERE):
        record = _interface(start, lines)
        if record["interface"] in interfaces:
            raise PackError(f"{_INTERFACE_WHERE}: duplicate interface {record['interface']}")
        interfaces[record["interface"]] = record
    return interfaces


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
            raise PackError(f"{where}: unrecognized line {text!r}")
        elif not blocks:
            raise PackError(f"{where}: text before the first block {text!r}")
        else:
            blocks[-1][1].append(text)
    return blocks


def _one(lines, pattern, where, name, *, required=True):
    found = [match for match in map(pattern.fullmatch, lines) if match is not None]
    if len(found) > 1:
        raise PackError(f"{where} repeats the {name} line")
    if not found:
        if required:
            raise PackError(f"{where} has no {name} line")
        return None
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


def _neighbor(start: re.Match, lines: list[str]) -> dict:
    router_id = f.ipv4(start["router_id"], _NEIGHBOR_WHERE, "neighbor router id")
    where = f"{_NEIGHBOR_WHERE} neighbor {router_id}"
    address = f.ipv4(start["address"], where, "interface address")
    _tail(lines, _N_TAIL, where, _N_TRAILER)
    located = _one(lines, _N_AREA, where, "area and interface")
    status = _one(lines, _N_STATE, where, "priority and state")
    roles = _one(lines, _N_ROLES, where, "DR and BDR")
    up = _one(lines, _N_UP, where, "uptime")

    dr = f.ipv4(roles["dr"], where, "DR address")
    bdr = f.ipv4(roles["bdr"], where, "BDR address")
    state = f.state(status["state"], where)
    return {
        "router_id": router_id,
        "interface": located["interface"],
        "address": address,
        "area": f.area(located["area"], where),
        "raw_area": located["area"],
        "state": state,
        "raw_state": status["state"],
        "neighbor_role": _neighbor_role(address, dr, bdr),
        "raw_role": roles.group(0),
        "priority": int(status["priority"]),
        "dr_address": dr,
        "bdr_address": bdr,
        "uptime": _uptime(up["uptime"], state),
        "state_changes": int(status["changes"]),
    }


def _neighbor_role(address: str, dr: str, bdr: str) -> str | None:
    """Derive the neighbor's role from the segment's DR and BDR interface addresses.

    IOS prints no role word in the detail block. With no DR on the segment
    (point-to-point, or before election) the role is not determined and is None,
    which selects the strict FULL expectation, never the 2-Way allowance.
    """
    if dr == f.NO_ROUTER:
        return None
    if address == dr:
        return "DR"
    if address == bdr:
        return "BDR"
    return "DROTHER"


def _uptime(rendering: str, state: str) -> dict:
    """Read the neighbor uptime with the shared IOS duration grammar.

    The hh:mm:ss and NdHHh renderings of this line were measured on OSPF on
    2026-09-23/24 (no 24:00:00; NdHHh truncates to the hour). ios_age holds that
    grammar and certifies it for its Established branch, so it is asked for that
    branch here. Certification then holds only for FULL.

    The 2026-09-27 clears showed what the clock counts: it kept counting through
    FULL, EXSTART, FULL caused by the far end, and reset only when the local
    process rebuilt the record. It is the neighbor record's age, not time in
    FULL. The semantics word belongs to the shared age vocabulary, which renames
    it to `neighbor_record_age`; this parser keeps the current word until then.
    """
    age = dict(ios_age(rendering, "Established"))
    age["semantics"] = "neighbor_up_duration"
    age["certified"] = age["certified"] and state == "FULL"
    return age


def _interface(start: re.Match, lines: list[str]) -> dict:
    name = start["interface"]
    where = f"{_INTERFACE_WHERE} interface {name}"
    process = _one(lines, _I_PROCESS, where, "process and router id")
    raw_network = process["network_type"]
    network = f.word(raw_network, _NETWORK_TYPES, where, "network type")
    if raw_network == _LOOPBACK:
        return _loopback(start, lines, process, where)
    _tail(lines, _I_TAIL, where)
    addressed = _one(lines, _I_ADDRESS, where, "internet address and area")
    status = _one(lines, _I_STATE, where, "state and priority")
    counts = _one(lines, _I_COUNTS, where, "neighbor count")
    dr = _one(lines, _I_DR, where, "designated router", required=False)
    bdr = _one(lines, _I_BDR, where, "backup designated router", required=False)
    hello_due = _one(lines, _I_HELLO_DUE, where, "hello due", required=False)

    adjacent = tuple(f.ipv4(match["router_id"], where, "adjacent neighbor router id")
                     for match in map(_I_ADJACENT.fullmatch, lines) if match is not None)
    neighbor_count, adjacent_count = int(counts["count"]), int(counts["adjacent"])
    if len(adjacent) != adjacent_count or adjacent_count > neighbor_count:
        raise PackError(
            f"{where} lists {len(adjacent)} adjacent neighbors against a stated "
            f"adjacent count of {adjacent_count} of {neighbor_count}"
        )
    if len(set(adjacent)) != len(adjacent):
        raise PackError(f"{where} lists an adjacent neighbor twice")

    local_state = status["state"]
    local_role = f.word(local_state, _LOCAL_ROLES, where, "interface state")
    router_id = f.ipv4(process["router_id"], where, "router id")
    dr_id = None if dr is None else f.ipv4(dr["router_id"], where, "DR id")
    bdr_id = None if bdr is None else f.ipv4(bdr["router_id"], where, "BDR id")
    f.check_role(local_role, router_id, dr_id, bdr_id, where, f"State {local_state}")
    return {
        **_common(start, addressed, process, where),
        "local_role": local_role,
        "raw_local_state": local_state,
        "network_type": network,
        "passive": _passive(hello_due),
        "priority": int(status["priority"]),
        "dr_router_id": dr_id,
        "bdr_router_id": bdr_id,
        "neighbor_count": neighbor_count,
        "adjacent_count": adjacent_count,
        "adjacent_neighbors": adjacent,
    }


def _loopback(start: re.Match, lines: list[str], process: re.Match, where: str) -> dict:
    """Read a LOOPBACK block, which ends on the stub host line and prints no state.

    The device prints no role, priority, DR, neighbor count or hello timer for a
    loopback, so those fields are None: not read, never guessed. A LOOPBACK block
    that prints any of them is a shape no capture shows and is refused.
    """
    _tail(lines, _I_LOOPBACK_TAIL, where)
    for label, pattern in _NOT_IN_LOOPBACK:
        if any(re.fullmatch(pattern, line) for line in lines):
            raise PackError(f"{where} is a LOOPBACK block with a {label} line")
    addressed = _one(lines, _I_ADDRESS, where, "internet address and area")
    return {
        **_common(start, addressed, process, where),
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
    }


def _common(start: re.Match, addressed: re.Match, process: re.Match, where: str) -> dict:
    return {
        "interface": start["interface"],
        "area": f.area(addressed["area"], where),
        "raw_area": addressed["area"],
        "address": f.ipv4(addressed["address"], where, "interface address"),
        "prefix_length": int(addressed["length"]),
        "process": process["process"],
        "router_id": f.ipv4(process["router_id"], where, "router id"),
        "raw_network_type": process["network_type"],
        "cost": int(process["cost"]),
        "line_status": start["status"],
        "line_protocol": start["protocol"],
    }


def _passive(hello_due: re.Match | None) -> bool | None:
    """Read passive from the hello timer line.

    An interface that sends hellos prints when the next one is due, and that line
    is captured: it means not passive. The passive rendering is not captured, so
    without the line the value is undetermined (None), never guessed as passive.
    """
    return False if hello_due is not None else None
