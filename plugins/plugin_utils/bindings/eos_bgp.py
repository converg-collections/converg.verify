# SPDX-License-Identifier: GPL-3.0-or-later
"""BGP declarations and normalization for EOS."""
from __future__ import annotations

import json
from typing import Any

from ansible_collections.converg.verify.plugins.plugin_utils import contract as c
from ansible_collections.converg.verify.plugins.plugin_utils.addresses import is_canonical_ipv4
from ansible_collections.converg.verify.plugins.plugin_utils.age import eos_age
from ansible_collections.converg.verify.plugins.plugin_utils.categories.bgp import (
    CELL,
    BgpGlobalAdapter,
)
from ansible_collections.converg.verify.plugins.plugin_utils.packs.base import PackError
from ansible_collections.converg.verify.plugins.plugin_utils.packs.eos import PLATFORM

BGP_SUMMARY = "bgp_summary"


def normalize(read_id: str, raw: str) -> dict:
    """Normalize one declared EOS read."""
    if read_id != BGP_SUMMARY:
        raise PackError(f"{PLATFORM.pack_name} was asked for an unknown read {read_id!r}")
    return _summary(raw)


def _summary(raw: str) -> dict:
    try:
        payload = json.loads(raw, object_pairs_hook=_unique_object)
    except (TypeError, ValueError) as error:
        raise PackError(
            f"{PLATFORM.pack_name} could not read {BGP_SUMMARY}: "
            "the device did not return valid JSON"
        ) from error

    try:
        vrf = payload["vrfs"]["default"]
    except (KeyError, TypeError) as error:
        raise PackError(
            f"{PLATFORM.pack_name} could not read {BGP_SUMMARY}: "
            "the JSON has no default VRF section"
        ) from error

    if not isinstance(vrf, dict):
        raise PackError(
            f"{PLATFORM.pack_name} could not read {BGP_SUMMARY}: "
            "the default VRF section is not an object"
        )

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
        if is_canonical_ipv4(peer)
    }
    return {"local_as": local_as, "neighbors": neighbors}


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
        normalized_state = "Idle"
        prefixes = None

    return {
        "state": normalized_state,
        "remote_as": remote_as,
        "prefixes": prefixes,
        "age": eos_age(data.get("upDownTime"), normalized_state),
    }


READS = (
    c.FamilyRead(PLATFORM.platform, "bgp_summary", CELL, "show ip bgp summary vrf default | json",
                 True, False,
                 "uncertified_clock_basis"),
)
# Preconditions interpret the summary and never supply intent.
SUMMARY_PRECONDITIONS = "S-eos-ipv4-scope: existing merged BGP IPv4 verification scope"
ADMISSIONS = tuple(
    c.Admission(attribute, field, read.platform,
                justification + "; " + SUMMARY_PRECONDITIONS,
                f"tests/unit/fixtures/eos_bgp_summary_{negative}.json",
                f"{read.command} / {human}", witness)
    for read in READS
    for attribute, field, justification, negative, human, witness in (
        ("local_as", "local_as", "S-reader-local-as", "established", "local AS", None),
        ("remote_as", "remote_as", "S-reader-remote-as", "established", "peer AS", None),
        ("present", "present", "S-cell-membership", "no_neighbors", "neighbor row", None),
        ("ipv4_unicast", "present", "S-cell-membership", "no_neighbors", "neighbor row", None),
        ("enabled", "state", "S-reader-state; S-timer; S-reset; S-grain; S-clock; S-snapshot",
         "idle", "peerState", "age" if read.witness_carrying else None),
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
    ),
}

BINDING = c.Binding("bgp", PLATFORM.platform, READS, ADMISSIONS, normalize, ADAPTERS)
