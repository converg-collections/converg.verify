# SPDX-License-Identifier: GPL-3.0-or-later
"""EtherChannel and LACP read parsers for EOS.

Command JSON parsers and the registered LAG binding.

The reads are the EOS LAG reads declared in `lag_fields`. cEOS 4.32.0F refuses every `show lacp neighbor` form (`% Unavailable
command (This command is deprecated by 'show lacp peer')`), so the partner
read is `show lacp peer detailed | json`. Each parser is certified on cEOS
4.32.0F where it passes byte for byte on the committed captures named in
tests/unit/fixtures/CAPTURE-NOTES.md; `CERTIFIED` says which. vEOS-lab 4.36.1F
has no LAG JSON capture yet (a later vEOS lab capture adds it); until
then a key is required when cEOS 4.32 prints it every time. The published
ANTA, NANOG 77 and autonet samples stay as second fixtures.

Records are keyed by interface name; EOS prints canonical names, and a key
that is not canonical is refused.

Each parser fails closed: invalid JSON, a device refusal, a duplicate JSON
key, a missing section, a member listed twice, a pair of known words that
disagree, or a field of the wrong type (a word printed as a number, a null or
an object included) refuses the whole read. Keys the parser does not read are
ignored, as for BGP. A string outside its table (`actorPortStatus`,
`lacpMode`, `protocol`) is not a refusal: it is an unreadable part on that
member (`lag_fields.UnknownWord`), the member object bounds it, and the
parser returns a `ParseResult` with every other field and member read as
usual. A member key that is a well-formed name of an interface type the
table does not hold is a whole-record part (`uncertified_name`) keyed on the
name as printed: its object is still checked, none of its fields is kept, and
its bundle's member fields are a part too. A read with no part returns the
plain mapping, as before. Bundle keys must be canonical Port-Channel names.
"""
from __future__ import annotations

import json
import math
import re
from collections.abc import Callable, Mapping
from typing import Any

from ansible_collections.converg.verify.plugins.plugin_utils.bindings import lag_fields as f
from ansible_collections.converg.verify.plugins.plugin_utils.contract import ParseResult
from ansible_collections.converg.verify.plugins.plugin_utils.packs.base import PackError
from ansible_collections.converg.verify.plugins.plugin_utils.packs.eos import PLATFORM

_PLATFORM = PLATFORM.platform
# The key domain every EOS LAG read declares: canonical interface names.
KEY_DOMAIN = f.key_domain(_PLATFORM)
_SUMMARY_WHERE = f"{PLATFORM.pack_name} {f.SUMMARY_READ}"
_INTERNAL_WHERE = f"{PLATFORM.pack_name} {f.LACP_INTERNAL_READ}"
_NEIGHBOR_WHERE = f"{PLATFORM.pack_name} {f.LACP_NEIGHBOR_READ}"
_SYS_ID_WHERE = f"{PLATFORM.pack_name} {f.SYS_ID_READ}"
_COUNTERS_WHERE = f"{PLATFORM.pack_name} {f.COUNTERS_READ}"

_COLON_MAC = re.compile(r"[0-9a-f]{2}(?::[0-9a-f]{2}){5}")
_COUNTER_LIMIT = 1 << 64
_COUNTERS = {
    "lacpdusRxCount": "lacpdus_received",
    "lacpdusTxCount": "lacpdus_sent",
    "markersRxCount": "markers_received",
    "markersTxCount": "markers_sent",
    "markerResponseRxCount": "marker_responses_received",
    "markerResponseTxCount": "marker_responses_sent",
    "illegalRxCount": "illegal_received",
}
# Partner fields both LACP reads print, compared member by member: the interface read spells the system id `partnerSysId`, the
# peer read `partnerSystemId`.
_PARTNER_FIELDS = ("partner_system", "partner_port", "partner_oper_key",
                   "partner_port_priority", "partner_state")


def parse_port_channel(raw: str) -> Mapping[str, object] | ParseResult:
    """Parse `show port-channel detailed | json` (`show port-channel | json` too).

    Returns `bundles` and `members`. A bundle with no member is kept, with an
    empty member tuple: it is present (`eos_port_channel_detailed_no_members.json`,
    after an EOS module run that removed every member). A bundle the read does not list is absent. A member's
    `listed` is the list it appears in, `active` or `inactive`.

    An active LACP port prints `lacpMode` and `protocol` together; static ports
    may print only `protocol: static` (the later static capture). `summary_mode`
    is the mode they mean (`lag_fields.eos_summary_mode`: `off` with `static`
    is `on`). An inactive port prints neither (certified), so its
    `summary_mode` is None and the mode comes from another source. A
    `lacpMode` or `protocol` string outside the tables is an unreadable part
    on that member (`mode` and `mode_source`): the record keeps both raw words
    and has no `summary_mode` key at all, which is how the decode join tells
    "unreadable" (a part names it) from None, "not printed". A known pair that
    disagrees (`off` with `lacp`) still refuses the read.
    `reasonUnconfigured` is free text, sometimes empty: it is kept as
    `raw_reason` and never carries a claim. `timeBecameInactive: 0.0` means
    never (`eos_port_channel_detailed_never_inactive.json`). A non-empty
    `rxPorts` is refused: no capture shows what it holds.
    """
    payload = _load(raw, _SUMMARY_WHERE)
    channels = _object(_required(payload, "portChannels", _SUMMARY_WHERE),
                       _SUMMARY_WHERE, "portChannels")
    parts: list = []
    bundles: dict[str, dict] = {}
    members: dict[str, dict] = {}
    seen: dict[str, str] = {}  # every member key printed, with where it was listed
    for name, data in channels.items():
        where = f"{_SUMMARY_WHERE} {name}"
        _canonical_key(name, _SUMMARY_WHERE)
        data = _object(data, where, name)
        rx_ports = data.get("rxPorts", {})
        if not isinstance(rx_ports, dict) or rx_ports:
            raise PackError(f"{where} has rxPorts entries, which no capture explains")
        listed = []
        for key in ("activePorts", "inactivePorts"):
            _required(data, key, where)
        # Walk the two lists in the device's own order, so members read as printed.
        for key in (key for key in data if key in {"activePorts", "inactivePorts"}):
            list_name = "active" if key == "activePorts" else "inactive"
            ports = _object(data[key], where, key)
            for member, detail in ports.items():
                certified = _member_key(member, where)
                if member in seen:
                    raise PackError(
                        f"{where}: member {member} is also listed under {seen[member]}")
                seen[member] = f"{name} {list_name}"
                record = _port_channel_member(name, list_name, member, detail,
                                              parts if certified else [])
                if not certified:
                    f.uncertified_member(parts, member, json.dumps(member), where)
                    f.members_unlisted(parts, name, ("members", "active_members"),
                                       json.dumps(member))
                    continue
                members[member] = record
                listed.append(member)
        bundles[name] = {
            "members": tuple(listed),
            "active_members": sum(members[m]["listed"] == "active" for m in listed),
            "min_links": _optional_count(data, "minLinks", where),
            "inactive_lag": _optional_bool(data, "inactiveLag", where),
            "fallback_state": _optional_text(data, "fallbackState", where),
            "current_weight": _optional_count(data, "currWeight", where),
            "max_weight": _optional_count(data, "maxWeight", where),
        }
    return f.parse_result({"bundles": bundles, "members": members}, parts)


def _port_channel_member(bundle: str, listed: str, member: str, detail: Any,
                         parts: list) -> dict:
    where = f"{_SUMMARY_WHERE} {bundle} member {member}"
    detail = _object(detail, where, member)
    printed = [key for key in ("lacpMode", "protocol") if key in detail]
    if len(printed) == 1 and not (printed == ["protocol"] and detail["protocol"] == "static"):
        raise PackError(f"{where} prints {printed[0]} without "
                        f"{'protocol' if printed[0] == 'lacpMode' else 'lacpMode'}")
    record: dict[str, Any] = {"bundle": bundle, "listed": listed}
    if printed == ["protocol"] and detail["protocol"] == "static":
        record["summary_mode"] = "on"
    elif not printed:
        record["summary_mode"] = None
    else:
        for key in printed:
            _word(detail[key], where, key)
        try:
            record["summary_mode"] = f.eos_summary_mode(detail["lacpMode"], detail["protocol"],
                                                        where, key=member)
        except f.UnknownWord as word:
            parts.append(word.part())
    return record | {
        "raw_lacp_mode": detail.get("lacpMode"),
        "raw_protocol": detail.get("protocol"),
        "raw_reason": _optional_text(detail, "reasonUnconfigured", where, empty=True),
        "time_became_active": _optional_epoch(detail, "timeBecameActive", where),
        "time_became_inactive": _optional_epoch(detail, "timeBecameInactive", where),
    }


def parse_lacp_interface(raw: str) -> Mapping[str, dict] | ParseResult:
    """Parse `show lacp interface detailed | json`, the `lag.lacp_internal` read.

    One read carries actor and partner: the actor port
    status word, state, port id, priority and oper key; the partner system
    id, port id, state, oper key and priority; and `details.actorLastRxTime`,
    the time of the last LACPDU received, which the device clock read anchors
    for `partner_age`. cEOS 4.32.0F prints every one of these keys on
    every member it lists, so each is required. cEOS lists only members in
    sync: a static member is absent, and a bundle whose members are not in
    sync prints `interfaces: {}` (`eos_lacp_interface_detailed_empty.json`).
    `orphanPorts` must be empty: no capture shows a non-empty one. An
    `actorPortStatus` word outside the table is an unreadable part on that
    member (`_actor_port_status`).
    """
    payload = _load(raw, _INTERNAL_WHERE)
    records, parts = _per_member(payload, _INTERNAL_WHERE, _lacp_interface_member)
    _no_orphans(payload, _INTERNAL_WHERE)
    return f.parse_result(records, parts)


def _lacp_interface_member(bundle: str, member: str, detail: dict, where: str,
                           parts: list) -> dict:
    details = _object(_required(detail, "details", where), where, "details")
    system = _required(detail, "partnerSysId", where)
    return {
        "bundle": bundle,
        **_actor_port_status(detail, member, where, parts),
        "actor_state": f.state_from_booleans(
            _required(detail, "actorPortState", where), f"{where} actorPortState"),
        "actor_port": _json_count(_required(detail, "actorPortId", where), where, "actorPortId"),
        "actor_port_priority": _json_count(_required(detail, "actorPortPriority", where),
                                           where, "actorPortPriority"),
        "actor_oper_key": f.hex_number(_required(detail, "actorOperKey", where), where,
                                       "actorOperKey"),
        "partner_system": f.system_id(system, "eos", where),
        "raw_partner_system": system,
        "partner_port": _json_count(_required(detail, "partnerPortId", where), where,
                                    "partnerPortId"),
        "partner_port_priority": _json_count(_required(detail, "partnerPortPriority", where),
                                             where, "partnerPortPriority"),
        "partner_oper_key": f.hex_number(_required(detail, "partnerOperKey", where), where,
                                         "partnerOperKey"),
        "partner_state": f.state_from_booleans(
            _required(detail, "partnerPortState", where), f"{where} partnerPortState"),
        "actor_last_rx": _required_epoch(details, "actorLastRxTime", where),
        "actor_churn_state": _optional_text(details, "actorChurnState", where),
        "partner_churn_state": _optional_text(details, "partnerChurnState", where),
    }


def parse_lacp_peer(raw: str) -> Mapping[str, dict] | ParseResult:
    """Parse `show lacp peer detailed | json`, the `lag.lacp_neighbor` read.

    Partner records keyed by member. The read has no age field (the silent-partner captures), so
    `partner_age` is not read here. cEOS drops a member from this read when
    its partner expires (`eos_lacp_peer_detailed_expired.json`), which is
    half of EOS `partner_fresh`. The published NANOG 77
    `show lacp neighbor | json` sample has the same member shape without
    `details`; that command no longer exists on cEOS 4.32. An
    `actorPortStatus` word outside the table is an unreadable part on that
    member (`_actor_port_status`).
    """
    payload = _load(raw, _NEIGHBOR_WHERE)
    records, parts = _per_member(payload, _NEIGHBOR_WHERE, _peer_member)
    _no_orphans(payload, _NEIGHBOR_WHERE)
    return f.parse_result(records, parts)


def _peer_member(bundle: str, member: str, detail: dict, where: str, parts: list) -> dict:
    system = _required(detail, "partnerSystemId", where)
    if "details" in detail:
        _object(detail["details"], where, "details")
    return {
        "bundle": bundle,
        **_actor_port_status(detail, member, where, parts),
        "partner_system": f.system_id(system, "eos", where),
        "raw_partner_system": system,
        "partner_oper_key": f.hex_number(_required(detail, "partnerOperKey", where),
                                         where, "partnerOperKey"),
        "partner_port": _json_count(_required(detail, "partnerPortId", where),
                                    where, "partnerPortId"),
        "partner_port_priority": _json_count(_required(detail, "partnerPortPriority", where),
                                             where, "partnerPortPriority"),
        "partner_state": f.state_from_booleans(
            _required(detail, "partnerPortState", where), f"{where} partnerPortState"),
    }


def partner_reads_agree(interface_records: Mapping[str, dict],
                        peer_records: Mapping[str, dict]) -> None:
    """Refuse a member whose partner fields differ between the two LACP reads.

    The decode join calls this, with the two parsed values (a
    `ParseResult` is a mapping of its value). A member in only one of
    the two reads is not a disagreement: the reads are taken moments apart and
    cEOS drops an expired member from each at its own time. It is the
    presence rule of `lag_fields.eos_partner_fresh` that uses that.
    """
    for member in sorted(set(interface_records) & set(peer_records)):
        ours, theirs = interface_records[member], peer_records[member]
        for field in ("bundle", *_PARTNER_FIELDS):
            if ours[field] != theirs[field]:
                raise PackError(
                    f"{PLATFORM.pack_name}: {member} {field} is {ours[field]!r} in "
                    f"{f.LACP_INTERNAL_READ} but {theirs[field]!r} in {f.LACP_NEIGHBOR_READ}")


def parse_sys_id(raw: str) -> Mapping[str, object]:
    """Parse `show lacp sys-id detailed | json` (the plain form too).

    The system id prints as upper case hex priority and a dashed MAC
    (`00C8,00-1c-73-e5-fa-09`); the detailed form adds `details.priority` in
    decimal and `details.address` as a colon MAC, which must say the same.
    `miscLacpSysIds` must be empty: no capture shows a non-empty one.
    """
    payload = _load(raw, _SYS_ID_WHERE)
    system = _required(payload, "systemId", _SYS_ID_WHERE)
    priority, mac = f.system_id(system, "eos", _SYS_ID_WHERE)
    misc = _required(payload, "miscLacpSysIds", _SYS_ID_WHERE)
    if misc != []:
        raise PackError(f"{_SYS_ID_WHERE} has miscLacpSysIds entries, which no capture explains")
    if "details" in payload:
        details = _object(payload["details"], _SYS_ID_WHERE, "details")
        stated = _json_count(_required(details, "priority", _SYS_ID_WHERE), _SYS_ID_WHERE,
                             "priority")
        address = _required(details, "address", _SYS_ID_WHERE)
        if not isinstance(address, str) or _COLON_MAC.fullmatch(address) is None:
            raise PackError(f"{_SYS_ID_WHERE} has an invalid address (type {type(address).__name__})")
        if (stated, address) != (priority, mac):
            raise PackError(f"{_SYS_ID_WHERE}: systemId {system!r} disagrees with details "
                            f"priority {stated} and address {address!r}")
    return {"system_priority": priority, "system_mac": mac, "raw": system}


def parse_counters(raw: str) -> Mapping[str, dict] | ParseResult:
    """Parse `show lacp counters all-ports | json` into COUNTER records keyed by member.

    `all-ports` lists members that are not bundled too, so this read prints
    every `actorPortStatus` word cEOS uses: `bundled`, `negotiation` and
    `mismatchAgg` are certified. Every count is required. A word outside the
    table is an unreadable part on that member; its counts are still read.
    """
    payload = _load(raw, _COUNTERS_WHERE)
    records, parts = _per_member(payload, _COUNTERS_WHERE, _counters_member)
    _no_orphans(payload, _COUNTERS_WHERE)
    return f.parse_result(records, parts)


def _counters_member(bundle: str, member: str, detail: dict, where: str, parts: list) -> dict:
    record = {"bundle": bundle, **_actor_port_status(detail, member, where, parts)}
    for key, field in _COUNTERS.items():
        value = _required(detail, key, where)
        if isinstance(value, bool) or not isinstance(value, int):
            raise PackError(f"{where} has an invalid {key} (type {type(value).__name__})")
        record[field] = f.unsigned(value, where, key, limit=_COUNTER_LIMIT)
    return record


def _actor_port_status(detail: dict, member: str, where: str, parts: list) -> dict:
    """`{"actor_port_status": word}`, or `{}` and one part for a word outside the table.

    The part leaves `member_state` unread on that member: the word is the
    device's own LACP statement about it, and `eos_member_state` cross-checks
    the port-channel listing against it. With the word unread the decode join
    has no cross-check, so no member state is claimed from the listing alone.
    """
    word = _word(_required(detail, "actorPortStatus", where), where, "actorPortStatus")
    try:
        f.eos_actor_port_status(word, where, key=member)
    except f.UnknownWord as unknown:
        parts.append(unknown.part())
        return {}
    return {"actor_port_status": word}


def _word(value: Any, where: str, key: str) -> str:
    """A vocabulary word must be printed as a string; any other JSON type is refused."""
    if not isinstance(value, str):
        raise PackError(f"{where} has an invalid {key} (type {type(value).__name__}): not a string")
    return value


def _per_member(payload: dict, where: str, build: Callable) -> tuple[dict[str, dict], list]:
    channels = _object(_required(payload, "portChannels", where), where, "portChannels")
    parts: list = []
    records: dict[str, dict] = {}
    seen: dict[str, str] = {}  # every member key printed, with its bundle
    for bundle, data in channels.items():
        _canonical_key(bundle, where)
        bundle_where = f"{where} {bundle}"
        data = _object(data, bundle_where, bundle)
        interfaces = _object(_required(data, "interfaces", bundle_where), bundle_where,
                             "interfaces")
        for member, detail in interfaces.items():
            certified = _member_key(member, bundle_where)
            if member in seen:
                raise PackError(
                    f"{bundle_where}: member {member} is also listed under {seen[member]}")
            seen[member] = bundle
            member_where = f"{bundle_where} member {member}"
            record = build(bundle, member, _object(detail, member_where, member),
                           member_where, parts if certified else [])
            if certified:
                records[member] = record
            else:
                f.uncertified_member(parts, member, json.dumps(member), bundle_where)
    return records, parts


def _no_orphans(payload: dict, where: str) -> None:
    orphans = payload.get("orphanPorts", {})
    if not isinstance(orphans, dict) or orphans:
        raise PackError(f"{where} has orphanPorts entries, which no capture explains")


def _canonical_key(name: Any, where: str) -> None:
    if f.interface_name(_PLATFORM, name, where) != name:
        raise PackError(f"{where}: the device key (type {type(name).__name__}) is not in canonical form")


def _member_key(name: Any, where: str) -> bool:
    """True for a canonical member key, False for a well-formed name of an unknown type.

    A known type in another form (`Et3`) and a malformed name refuse the read:
    EOS prints canonical names, so either is a rendering no capture shows.
    """
    canonical = f.interface_key(_PLATFORM, name, where)
    if canonical is None:
        return False
    if canonical != name:
        raise PackError(f"{where}: the device key (type {type(name).__name__}) is not in canonical form")
    return True


def _unique_object(pairs: list[tuple[str, Any]]) -> dict:
    result = {}
    for key, value in pairs:
        if key in result:
            raise PackError(f"duplicate JSON key (type {type(key).__name__})")
        result[key] = value
    return result


def _load(raw: str, where: str) -> dict:
    if isinstance(raw, str) and raw.startswith("% "):
        raise PackError(f"{where}: the device refused the command: "
                        f"(type {type(raw.splitlines()[0].strip()).__name__})")
    try:
        payload = json.loads(raw, object_pairs_hook=_unique_object)
    except (TypeError, ValueError) as error:
        raise PackError(f"{where}: the device did not return valid JSON") from error
    except PackError as error:
        raise PackError(f"{where}: {error}") from error
    return _object(payload, where, "the JSON document")


def _object(value: Any, where: str, name: str) -> dict:
    if not isinstance(value, dict):
        raise PackError(f"{where}: {name} is not an object")
    return value


def _required(data: dict, key: str, where: str) -> Any:
    if key not in data:
        raise PackError(f"{where} has no {key} field")
    return data[key]


def _optional_text(data: dict, key: str, where: str, *, empty: bool = False) -> str | None:
    """A printed string, or None when the key is not printed.

    `empty` admits the empty string: cEOS prints `reasonUnconfigured: ""` on
    an inactive member (`eos_port_channel_detailed_empty_reason.json`).
    """
    if key not in data:
        return None
    value = data[key]
    if not isinstance(value, str) or not (value or empty):
        raise PackError(f"{where} has an invalid {key} (type {type(value).__name__})")
    return value


def _json_count(value: Any, where: str, key: str) -> int:
    """A JSON integer, as the devices print these fields. A string is refused."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise PackError(f"{where} has an invalid {key} (type {type(value).__name__})")
    return f.unsigned(value, where, key)


def _optional_count(data: dict, key: str, where: str) -> int | None:
    return None if key not in data else _json_count(data[key], where, key)


def _optional_bool(data: dict, key: str, where: str) -> bool | None:
    if key not in data:
        return None
    if not isinstance(data[key], bool):
        raise PackError(f"{where} has an invalid {key} (type {type(data[key]).__name__})")
    return data[key]


def _required_epoch(data: dict, key: str, where: str) -> dict:
    _required(data, key, where)
    return _optional_epoch(data, key, where)


def _optional_epoch(data: dict, key: str, where: str) -> dict | None:
    """Read an EOS time field as `{"epoch": seconds or None, "never": bool}`.

    Returns None when the key is not printed: nothing was read. EOS prints
    `0.0` for an event that never happened; certified on cEOS 4.32.0F by
    `timeBecameInactive: 0.0` on a member that was in the bundle before
    (`eos_port_channel_detailed_never_inactive.json`), and the vEOS text form
    prints `Always` for the same case. `0.0` is kept as `{"epoch": None,
    "never": True}` for every EOS epoch field, so no epoch of zero can ever
    reach an interval (the witness rule belongs to the device clock read). Any
    other value is kept as the device's epoch number, unanchored until the
    `platform.clock` read exists.
    """
    if key not in data:
        return None
    value = data[key]
    if isinstance(value, bool) or not isinstance(value, (int, float)) \
            or not math.isfinite(value) or value < 0:
        raise PackError(f"{where} has an invalid {key} (type {type(value).__name__})")
    if value == 0:
        return {"epoch": None, "never": True}
    return {"epoch": float(value), "never": False}


# Parsers keyed by their read ids. Not a registry. Each binding declares
# `key_domain=KEY_DOMAIN` beside the parser.
PARSERS: Mapping[str, Callable[[str], Mapping]] = {
    f.SUMMARY_READ: parse_port_channel,
    f.LACP_INTERNAL_READ: parse_lacp_interface,
    f.LACP_NEIGHBOR_READ: parse_lacp_peer,
    f.SYS_ID_READ: parse_sys_id,
    f.COUNTERS_READ: parse_counters,
}

# Each parser and the committed cEOS 4.32.0F captures it passes on byte for
# byte (tests/unit/test_parse_eos_lag.py re-runs every one). No vEOS 4.36.1F
# JSON capture of these reads exists yet.
CERTIFIED: Mapping[str, tuple[str, ...]] = {
    f.SUMMARY_READ: (
        "lag_registered/eos_static_1.txt",
        "eos_port_channel_detailed_static.json", "eos_port_channel_detailed_inactive.json",
        "eos_port_channel_detailed_passive.json",
        "eos_port_channel_detailed_never_inactive.json",
        "eos_port_channel_detailed_no_members.json",
        "eos_port_channel_detailed_empty_reason.json", "eos_port_channel_detailed_silent.json",
        "eos_port_channel_detailed_expired.json", "eos_port_channel_detailed_rejoin.json"),
    f.LACP_INTERNAL_READ: (
        "eos_lacp_interface_detailed.json", "eos_lacp_interface_detailed_silent.json",
        "eos_lacp_interface_detailed_empty.json", "eos_lacp_interface_detailed_rejoin.json"),
    f.LACP_NEIGHBOR_READ: (
        "eos_lacp_peer_detailed.json", "eos_lacp_peer_detailed_priority.json",
        "eos_lacp_peer_detailed_silent.json", "eos_lacp_peer_detailed_expired.json"),
    f.SYS_ID_READ: ("eos_lacp_sys_id_detailed.json", "eos_lacp_sys_id_plain.json"),
    f.COUNTERS_READ: (
        "eos_lacp_counters.json", "eos_lacp_counters_negotiation.json",
        "eos_lacp_counters_mismatch.json", "eos_lacp_counters_no_members.json"),
}


from dataclasses import replace

from ansible_collections.converg.verify.plugins.plugin_utils import contract as c

READS = f.declared_reads(_PLATFORM, PARSERS, f.EOS_COMMANDS)
MEMBER_SINCE = c.WitnessSource('member_since', c.WitnessKind.EPOCH, 'eos_epoch_without_clock', resets_on_leaving=True)
READS = tuple(replace(read, witnesses=('member_since',), availability_reason='uncertified_clock_basis')
              if read.read_id == f.SUMMARY_READ else read for read in READS)
ADAPTERS = {adapter.action: adapter for adapter in (
    f.LagAdapter(_PLATFORM, resource) for resource in ('lag_interfaces', 'lacp', 'lacp_interfaces'))}
BINDING = c.Binding('lag', _PLATFORM, READS, f.admissions('eos_port_channel_detailed_static.json'), ADAPTERS,
                    witnesses=(MEMBER_SINCE,))
