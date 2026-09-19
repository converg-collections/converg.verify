# SPDX-License-Identifier: GPL-3.0-or-later
"""Arista EOS read planning and BGP summary normalization."""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any

from ansible_collections.converg.verify.plugins.plugin_utils.addresses import is_canonical_ipv4
from ansible_collections.converg.verify.plugins.plugin_utils.age import eos_age
from ansible_collections.converg.verify.plugins.plugin_utils.packs import PackError, Read

BGP_SUMMARY = "bgp_summary"


@dataclass(frozen=True)
class EosPack:
    """Describe EOS reads and normalize EOS vocabulary."""

    platform: str = "arista.eos.eos"
    name: str = "converg.verify.eos"
    version: str = "0.1.0"
    read_module: str = "arista.eos.eos_command"

    @property
    def family_read(self):
        from ansible_collections.converg.verify.plugins.plugin_utils.categories.bgp import (
            CATEGORY,
            CELL,
        )

        return CATEGORY.read(self.platform, CELL)

    def facts(self, device, value):
        from ansible_collections.converg.verify.plugins.plugin_utils.categories.bgp import CATEGORY

        return CATEGORY.decode(device, value, self.family_read.cell)

    def plan_reads(self, obligations: object) -> list[Read]:
        """Plan the one summary read needed for every 0.1.0 obligation."""
        return [Read(BGP_SUMMARY, "show ip bgp summary vrf default | json")]

    def normalize(self, read_id: str, raw: str) -> dict:
        """Normalize one declared EOS read."""
        if read_id != BGP_SUMMARY:
            raise PackError(f"{self.name} was asked for an unknown read {read_id!r}")
        return self._summary(raw)

    def _summary(self, raw: str) -> dict:
        try:
            payload = json.loads(raw, object_pairs_hook=_unique_object)
        except (TypeError, ValueError) as error:
            raise PackError(
                f"{self.name} could not read {BGP_SUMMARY}: "
                "the device did not return valid JSON"
            ) from error

        try:
            vrf = payload["vrfs"]["default"]
        except (KeyError, TypeError) as error:
            raise PackError(
                f"{self.name} could not read {BGP_SUMMARY}: "
                "the JSON has no default VRF section"
            ) from error

        if not isinstance(vrf, dict):
            raise PackError(
                f"{self.name} could not read {BGP_SUMMARY}: "
                "the default VRF section is not an object"
            )

        try:
            local_as = _as_number(vrf["asn"], "local AS", self.name)
            peers = vrf["peers"]
        except KeyError as error:
            raise PackError(
                f"{self.name} could not read {BGP_SUMMARY}: "
                f"the default VRF has no {error.args[0]} field"
            ) from error

        if not isinstance(peers, dict):
            raise PackError(
                f"{self.name} could not read {BGP_SUMMARY}: peers is not an object"
            )

        neighbors = {
            str(peer): _neighbor(str(peer), data, self.name)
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


PACK = EosPack()
