# SPDX-License-Identifier: GPL-3.0-or-later
"""EtherChannel and LACP read parsers for EOS. Uncertified drafts.

Pure functions over command JSON. Nothing here is registered yet.

Every shape below comes from published third-party data, not from our lab,
listed in tests/unit/fixtures/CAPTURE-NOTES.md: `show lacp neighbor | json`
from a real device in the NANOG 77 NRFU tutorial, `show lacp interface
detailed | json` from the ANTA unit test data, and `show port-channel detailed
| json` from the autonet-arista test fixtures. Keys are unverified on cEOS
4.32.0F until a cEOS capture of a healthy bundle. Interface names are kept as the device printed
them.

`lag.sys_id` (`show lacp sys-id | json`) has no parser: no published JSON
sample was found, and a parser written against guessed keys would be an
invented grammar. It is written from the read-only baseline capture.

Each parser fails closed: invalid JSON, a duplicate JSON key, a missing
section, a member listed twice, or a field of the wrong type is refused.
Keys the parser does not read are ignored, as for BGP. A `lacpMode` or
`actorPortStatus` word outside its table is an unknown word on that member
(`lag_fields.UnknownWord`); until the partial-read type exists it refuses the
read.
"""
from __future__ import annotations

import json
import math
from collections.abc import Callable, Mapping
from typing import Any

from ansible_collections.converg.verify.plugins.plugin_utils.bindings import lag_fields as f
from ansible_collections.converg.verify.plugins.plugin_utils.packs.base import PackError
from ansible_collections.converg.verify.plugins.plugin_utils.packs.eos import PLATFORM

_SUMMARY_WHERE = f"{PLATFORM.pack_name} {f.SUMMARY_READ}"
_INTERNAL_WHERE = f"{PLATFORM.pack_name} {f.LACP_INTERNAL_READ}"
_NEIGHBOR_WHERE = f"{PLATFORM.pack_name} {f.LACP_NEIGHBOR_READ}"


def parse_port_channel(raw: str) -> Mapping[str, object]:
    """Parse `show port-channel detailed | json` (`show port-channel | json` too).

    Returns `bundles` keyed by Port-Channel name and `members` keyed by member
    name. A member's `listed` is the list it appears in, `active` or
    `inactive`; `lag_fields.eos_member_state` maps it, with the LACP read's
    word, to the member state vocabulary in the decode join. The only published
    detailed sample carries `lacpMode` and `protocol` on the active member only;
    the inactive member has `reasonUnconfigured` and `timeBecameInactive` alone,
    so they are optional here. `reasonUnconfigured` is free text: it is kept as
    `raw_reason` for the detail and never carries a claim. A
    non-empty `rxPorts` is refused: no sample shows what it holds.
    """
    payload = _load(raw, _SUMMARY_WHERE)
    channels = _object(_required(payload, "portChannels", _SUMMARY_WHERE),
                       _SUMMARY_WHERE, "portChannels")
    bundles: dict[str, dict] = {}
    members: dict[str, dict] = {}
    for name, data in channels.items():
        where = f"{_SUMMARY_WHERE} {name}"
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
                if member in members:
                    raise PackError(
                        f"{where}: member {member} is also listed under "
                        f"{members[member]['bundle']} {members[member]['listed']}")
                members[member] = _port_channel_member(name, list_name, member, detail)
                listed.append(member)
        bundles[name] = {
            "members": tuple(listed),
            "active_members": sum(members[m]["listed"] == "active" for m in listed),
            "min_links": _optional_count(data, "minLinks", where),
            "inactive_lag": _optional_bool(data, "inactiveLag", where),
        }
    return {"bundles": bundles, "members": members}


def _port_channel_member(bundle: str, listed: str, member: str, detail: Any) -> dict:
    where = f"{_SUMMARY_WHERE} {bundle} member {member}"
    detail = _object(detail, where, member)
    return {
        "bundle": bundle,
        "listed": listed,
        # A printed null is a word the table does not hold, not an absent key.
        "lacp_mode": (f.eos_lacp_mode(detail["lacpMode"], where, key=member)
                      if "lacpMode" in detail else None),
        "protocol": _optional_text(detail, "protocol", where),
        "raw_reason": _optional_text(detail, "reasonUnconfigured", where),
        "time_became_active": _optional_epoch(detail, "timeBecameActive", where),
        "time_became_inactive": _optional_epoch(detail, "timeBecameInactive", where),
    }


def parse_lacp_interface(raw: str) -> Mapping[str, dict]:
    """Parse `show lacp interface detailed | json` into records keyed by member.

    Both state objects must name all eight bits. `orphanPorts` must be empty:
    no sample shows a non-empty one, so its members cannot be placed.
    """
    payload = _load(raw, _INTERNAL_WHERE)
    records = _per_member(payload, _INTERNAL_WHERE, _lacp_interface_member)
    orphans = payload.get("orphanPorts", {})
    if not isinstance(orphans, dict) or orphans:
        raise PackError(f"{_INTERNAL_WHERE} has orphanPorts entries, which no capture explains")
    return records


def _lacp_interface_member(bundle: str, member: str, detail: dict, where: str) -> dict:
    details = detail.get("details", {})
    details = _object(details, where, "details")
    return {
        "bundle": bundle,
        "actor_port_status": _actor_port_status(detail, member, where),
        "actor_state": f.state_from_booleans(
            _required(detail, "actorPortState", where), f"{where} actorPortState"),
        "partner_state": f.state_from_booleans(
            _required(detail, "partnerPortState", where), f"{where} partnerPortState"),
        "actor_churn_state": _optional_text(details, "actorChurnState", where),
        "partner_churn_state": _optional_text(details, "partnerChurnState", where),
    }


def parse_lacp_neighbor(raw: str) -> Mapping[str, dict]:
    """Parse `show lacp neighbor | json` into partner records keyed by member.

    The schema's read is the `detailed` form; its keys are unknown until a cEOS
    capture with a silent partner, which also looks for an age field. This parser holds the plain form
    the published sample shows. It has no partner age, so `partner_age` is None.
    """
    payload = _load(raw, _NEIGHBOR_WHERE)
    records = _per_member(payload, _NEIGHBOR_WHERE, _neighbor_member)
    orphans = payload.get("orphanPorts", {})
    if not isinstance(orphans, dict) or orphans:
        raise PackError(f"{_NEIGHBOR_WHERE} has orphanPorts entries, which no capture explains")
    return records


def _neighbor_member(bundle: str, member: str, detail: dict, where: str) -> dict:
    system = _required(detail, "partnerSystemId", where)
    return {
        "bundle": bundle,
        "actor_port_status": _actor_port_status(detail, member, where),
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
        "partner_age": None,
    }


def _actor_port_status(detail: dict, member: str, where: str) -> str:
    word = _required(detail, "actorPortStatus", where)
    f.eos_actor_port_status(word, where, key=member)
    return word


def _per_member(payload: dict, where: str, build: Callable) -> dict[str, dict]:
    channels = _object(_required(payload, "portChannels", where), where, "portChannels")
    records: dict[str, dict] = {}
    for bundle, data in channels.items():
        bundle_where = f"{where} {bundle}"
        data = _object(data, bundle_where, bundle)
        interfaces = _object(_required(data, "interfaces", bundle_where), bundle_where,
                             "interfaces")
        for member, detail in interfaces.items():
            if member in records:
                raise PackError(
                    f"{bundle_where}: member {member} is also listed under "
                    f"{records[member]['bundle']}")
            member_where = f"{bundle_where} member {member}"
            records[member] = build(bundle, member, _object(detail, member_where, member),
                                    member_where)
    return records


def _unique_object(pairs: list[tuple[str, Any]]) -> dict:
    result = {}
    for key, value in pairs:
        if key in result:
            raise PackError(f"duplicate JSON key {key!r}")
        result[key] = value
    return result


def _load(raw: str, where: str) -> dict:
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


def _text(value: Any, where: str, key: str) -> str:
    if not isinstance(value, str) or not value:
        raise PackError(f"{where} has an invalid {key} {value!r}")
    return value


def _optional_text(data: dict, key: str, where: str) -> str | None:
    return None if key not in data else _text(data[key], where, key)


def _json_count(value: Any, where: str, key: str) -> int:
    """A JSON integer, as the samples print these fields. A string is refused."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise PackError(f"{where} has an invalid {key} {value!r}")
    return f.unsigned(value, where, key)


def _optional_count(data: dict, key: str, where: str) -> int | None:
    return None if key not in data else _json_count(data[key], where, key)


def _optional_bool(data: dict, key: str, where: str) -> bool | None:
    if key not in data:
        return None
    if not isinstance(data[key], bool):
        raise PackError(f"{where} has an invalid {key} {data[key]!r}")
    return data[key]


def _optional_epoch(data: dict, key: str, where: str) -> dict | None:
    """Read an EOS time field as `{"epoch": seconds or None, "never": bool}`.

    Returns None when the key is not printed: nothing was read. EOS prints
    `0.0` for an event that never happened (`timeBecameInactive` of a port that
    was never active, published autonet sample). `0.0` is kept as
    `{"epoch": None, "never": True}` for every EOS epoch field, so no epoch of
    zero can ever reach an interval. Any other value is kept as the device's
    epoch number, unanchored until the EOS device clock read `platform.clock`
    exists. A cEOS capture of a member that was never active certifies `0.0`.
    """
    if key not in data:
        return None
    value = data[key]
    if isinstance(value, bool) or not isinstance(value, (int, float)) \
            or not math.isfinite(value) or value < 0:
        raise PackError(f"{where} has an invalid {key} {value!r}")
    if value == 0:
        return {"epoch": None, "never": True}
    return {"epoch": float(value), "never": False}


# Draft parsers keyed by their read ids. Not a registry.
# `lag.sys_id` is absent on purpose; see the module docstring.
PARSERS: Mapping[str, Callable[[str], Mapping]] = {
    f.SUMMARY_READ: parse_port_channel,
    f.LACP_INTERNAL_READ: parse_lacp_interface,
    f.LACP_NEIGHBOR_READ: parse_lacp_neighbor,
}
