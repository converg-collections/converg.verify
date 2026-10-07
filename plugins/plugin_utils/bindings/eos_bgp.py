# SPDX-License-Identifier: GPL-3.0-or-later
"""BGP declarations and normalization for EOS."""
from __future__ import annotations

import json
from typing import Any

from ansible_collections.converg.verify.plugins.plugin_utils import contract as c
from ansible_collections.converg.verify.plugins.plugin_utils.addresses import is_canonical_ip
from ansible_collections.converg.verify.plugins.plugin_utils.age import eos_age
from ansible_collections.converg.verify.plugins.plugin_utils.bindings.vrf_fields import vrf_key
from ansible_collections.converg.verify.plugins.plugin_utils.categories.bgp import (
    CELL,
    BgpGlobalAdapter,
    validate_summary,
)
from ansible_collections.converg.verify.plugins.plugin_utils.packs.base import PackError
from ansible_collections.converg.verify.plugins.plugin_utils.packs.eos import PLATFORM

BGP_SUMMARY = "bgp.summary"


def _summary(raw: str) -> dict | c.ParseResult:
    try:
        payload = json.loads(raw, object_pairs_hook=_unique_object)
    except (TypeError, ValueError) as error:
        raise PackError(
            f"{PLATFORM.pack_name} could not read {BGP_SUMMARY}: "
            "the device did not return valid JSON"
        ) from error

    vrfs = payload.get("vrfs") if isinstance(payload, dict) else None
    if not isinstance(vrfs, dict) or len(vrfs) != 1:
        if vrfs == {}:
            return c.ParseResult({"vrf": None, "local_as": None, "neighbors": {}}, (
                c.Unreadable("", None, "cell_not_readable",
                             "the device returned no VRF section: the VRF does not exist or BGP is disabled in it "
                             "(EOS prints the same empty answer for both)", "P-E-BGP-vrf-empty"),))
        raise PackError("the JSON must contain exactly one VRF section")
    name, vrf = next(iter(vrfs.items()))
    if not vrf_key(name) or not isinstance(vrf, dict) or vrf.get("vrf", name) != name:
        raise PackError("the VRF section is invalid")

    try:
        local_as = _as_number(vrf["asn"], "local AS", PLATFORM.pack_name)
        peers = vrf["peers"]
    except KeyError as error:
        raise PackError(
            f"{PLATFORM.pack_name} could not read {BGP_SUMMARY}: "
            f"the default VRF has no {error.args[0]} field"
        ) from error

    if not isinstance(peers, dict):
        raise PackError(
            f"{PLATFORM.pack_name} could not read {BGP_SUMMARY}: peers is not an object"
        )

    neighbors = {
        str(peer): _neighbor(str(peer), data, PLATFORM.pack_name)
        for peer, data in peers.items()
        if is_canonical_ip(peer)
    }
    unreadable = tuple(
        c.Unreadable(peer, frozenset({"state"}), "unknown_word",
                     data["peerStateIdleReason"][:200], "P-E-BGP-idle-reason")
        for peer, data in peers.items()
        if peer in neighbors and "peerStateIdleReason" in data
        and data["peerStateIdleReason"] not in {"Admin", "NoInterface"}
    )
    value = {"local_as": local_as, "neighbors": neighbors}
    if name != "default":
        value["vrf"] = name
    return c.ParseResult(value, unreadable) if unreadable else value


def _unique_object(pairs: list[tuple[str, Any]]) -> dict:
    result = {}
    for key, value in pairs:
        if key in result:
            raise PackError(f"duplicate JSON key {key!r}")
        result[key] = value
    return result


def _as_number(value: Any, field: str, pack_name: str) -> int:
    if isinstance(value, bool):
        valid = False
    elif isinstance(value, int):
        valid = True
    else:
        valid = isinstance(value, str) and value.isdigit()
    if not valid:
        raise PackError(
            f"{pack_name} could not read {BGP_SUMMARY}: {field} is not an integer"
        )
    return int(value)


def _neighbor(peer: str, data: Any, pack_name: str) -> dict:
    if not isinstance(data, dict):
        raise PackError(
            f"{pack_name} could not read {BGP_SUMMARY}: neighbor {peer} is not an object"
        )

    try:
        state = data["peerState"]
        remote_as = _as_number(data["asn"], f"neighbor {peer} remote AS", pack_name)
    except KeyError as error:
        raise PackError(
            f"{pack_name} could not read {BGP_SUMMARY}: "
            f"neighbor {peer} has no {error.args[0]} field"
        ) from error

    if not isinstance(state, str) or not state:
        raise PackError(
            f"{pack_name} could not read {BGP_SUMMARY}: "
            f"neighbor {peer} has an invalid peerState"
        )

    if "peerStateIdleReason" in data and (
            not isinstance(data["peerStateIdleReason"], str) or not data["peerStateIdleReason"]):
        raise PackError(f"{pack_name} neighbor {peer} has an invalid peerStateIdleReason")

    if state == "Established":
        try:
            prefixes = data["prefixAccepted"]
        except KeyError as error:
            raise PackError(
                f"{pack_name} could not read {BGP_SUMMARY}: "
                f"neighbor {peer} has no prefixAccepted field"
            ) from error
        if isinstance(prefixes, bool) or not isinstance(prefixes, int):
            raise PackError(
                f"{pack_name} could not read {BGP_SUMMARY}: "
                f"neighbor {peer} prefixAccepted is not an integer"
            )
        normalized_state = "Established"
    else:
        normalized_state = ("Idle (Admin)" if state == "Idle" and data.get("peerStateIdleReason") == "Admin"
                            else "Idle")
        prefixes = None

    return {
        "state": normalized_state,
        "raw_state": state,
        "remote_as": remote_as,
        "prefixes": prefixes,
        "age": eos_age(data.get("upDownTime"), normalized_state),
    }


def vrf_parameter(value):
    return isinstance(value, str) and c.READ_PARAMETER_TOKEN.fullmatch(value) is not None and value != "all"


def _default_summary(raw):
    result = _summary(raw)
    if result.get("vrf", "default") != "default":
        raise PackError("the JSON has no default VRF section")
    return result


READS = (
    c.Read("bgp.summary", CELL, "show ip bgp summary vrf default | json",
           _default_summary, True, ("age",),
           "uncertified_clock_basis", enumerates=True, key_domain=is_canonical_ip, schema=validate_summary),
    *(c.Read("bgp.summary", c.Cell.from_dict({"vrf": "{vrf}", "afi": afi, "safi": "unicast"}),
             f"show bgp {afi} unicast summary vrf {{vrf}} | json", _summary, True, ("age",),
             "uncertified_clock_basis", enumerates=True, key_domain=is_canonical_ip, schema=validate_summary,
             parameters=("vrf",), domains={"vrf": vrf_parameter}) for afi in ("ipv4", "ipv6")),
)
# Preconditions interpret the summary and never supply intent.
SUMMARY_PRECONDITIONS = "S-eos-ipv4-scope: existing merged BGP IPv4 verification scope"
ADMISSIONS = tuple(
    c.Admission(attribute, field,
                justification + "; " + SUMMARY_PRECONDITIONS,
                f"tests/unit/fixtures/eos_bgp_summary_{negative}.json",
                f"{read.command} / {human}", witness)
    for read in READS[:1]
    for attribute, field, justification, negative, human, witness in (
        ("local_as", "local_as", "S-reader-local-as", "established", "local AS", None),
        ("remote_as", "remote_as", "S-reader-remote-as", "established", "peer AS", None),
        ("present", "present", "S-cell-membership", "no_neighbors", "neighbor row", None),
        ("ipv4_unicast", "present", "S-cell-membership", "no_neighbors", "neighbor row", None),
        ("enabled", "state", "S-reader-state; S-timer; S-reset; S-grain; S-clock; S-snapshot",
         "idle", "peerState", "age" if read.witnesses else None),
    )
)
ADAPTERS = {
    "arista.eos.eos_bgp_global": BgpGlobalAdapter(
        action="arista.eos.eos_bgp_global",
        neighbor_key="neighbor",
        shutdown_is_dict=False,
        argspec_module=(
            "ansible_collections.arista.eos.plugins.module_utils.network.eos.argspec."
            "bgp_global.bgp_global"
        ),
        argspec_class="Bgp_globalArgs",
        vrf_list_key="vrfs",
    ),
}

BINDING = c.Binding(
    "bgp", PLATFORM.platform, READS, ADMISSIONS, ADAPTERS,
    witnesses=(c.WitnessSource(
        "age", c.WitnessKind.EPOCH, "eos_epoch",
        certified=(
            c.Certified(1, 0, 777600, c.FieldIn("state", {"Established"}), "established_duration"),
            c.Certified(1, 0, 777600, c.FieldIn("state", {"Idle", "Idle (Admin)"}), "since_last_established"),
        ),
        resets_on=("session drop", "clear ip bgp", "process restart", "device reload"),
        anchor_read="platform.clock", resets_on_leaving=True),),
)
