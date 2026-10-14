# SPDX-License-Identifier: GPL-3.0-or-later
"""Pure attachment joins shared by the category and the EOS parser API."""
from collections.abc import Mapping

from ansible_collections.converg.verify.plugins.plugin_utils import interfaces
from ansible_collections.converg.verify.plugins.plugin_utils.packs import interface_blocks as ib
from ansible_collections.converg.verify.plugins.plugin_utils.packs.base import PackError

SLOTS_READ = 'acl_attachment.slots'
SUMMARY4 = 'acl_attachment.summary4'
SUMMARY6 = 'acl_attachment.summary6'
SLOTS = ('ipv4_in', 'ipv4_out', 'ipv6_in', 'ipv6_out')
SOURCE_FIELDS = dict(zip(ib.SLOTS, SLOTS))
SERVICE_BINDINGS = frozenset({'bgp', 'control-plane'})
_V4_SUMMARY_WHERE = 'ACL attachment summary'


def interface_key(value):
    # This is the VRF interface-key grammar, without a dependency on bindings.
    return interfaces.well_formed(value)


def slot_name(value):
    return value is None or ib.interface_key(value)


def project_slots(blocks):
    families = ib.attachment_slots(blocks)
    return {name: {f'{afi}_{direction}': families[afi][name][f'{direction}_acl']
                   for afi in ('ipv4', 'ipv6') for direction in ('in', 'out')}
            for name in blocks}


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
            configured = tuple(map(tuple, item[f"configured_{direction}"]))
            active = tuple(map(tuple, item[f"active_{direction}"]))
            for point, vrf in configured:
                record = slot(point, vrf)
                if f"{direction}_acl" in record:
                    raise PackError(f"{where}: {point} has two {direction} lists, "
                                    f"{record[f'{direction}_acl']} and {name}")
                record[f"{direction}_acl"] = name
                record[f"{direction}_active"] = (
                    "active" if (point, vrf) in active else "inactive")
                record["raw_warnings"] = tuple(dict.fromkeys(
                    record["raw_warnings"] + tuple(item.get("raw_warnings", ()))))
            for point, vrf in active:
                if (point, vrf) not in configured:
                    raise PackError(f"{where}: list {name} is active {direction} on {point} "
                                    f"in VRF {vrf} without a configured binding")
    for record in result.values():
        if record["vrf"] is None:
            del record["vrf"]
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
