# SPDX-License-Identifier: GPL-3.0-or-later
"""Cisco IOS-XE read planning and BGP summary normalization."""

from __future__ import annotations

import re
from dataclasses import dataclass

from ansible_collections.converg.verify.plugins.plugin_utils.age import ios_age
from ansible_collections.converg.verify.plugins.plugin_utils.packs import PackError, Read

BGP_SUMMARY = "bgp_summary"

_LOCAL_AS = re.compile(r"\blocal AS number (?P<local_as>\d+)\b")
_IPV4_ADDRESS = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")


@dataclass(frozen=True)
class IosPack:
    """Describe IOS-XE reads and normalize IOS-XE vocabulary."""

    platform: str = "cisco.ios.ios"
    name: str = "converg.verify.ios"
    version: str = "0.1.0"
    read_module: str = "cisco.ios.ios_command"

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
        return [Read(BGP_SUMMARY, "show bgp ipv4 unicast summary")]

    def normalize(self, read_id: str, raw: str) -> dict:
        """Normalize one declared IOS-XE read."""
        if read_id != BGP_SUMMARY:
            raise PackError(f"{self.name} was asked for an unknown read {read_id!r}")
        return self._summary(raw)

    def _summary(self, raw: str) -> dict:
        text = raw or ""
        if not text.strip():
            return {"local_as": None, "neighbors": {}}

        local_as_match = _LOCAL_AS.search(text)
        if local_as_match is None:
            raise PackError(
                f"{self.name} could not read {BGP_SUMMARY}: "
                "the output has no local AS line"
            )

        neighbors: dict[str, dict] = {}
        for line in text.splitlines():
            fields = line.split()
            if not fields or _IPV4_ADDRESS.fullmatch(fields[0]) is None:
                continue

            if len(fields) < 10:
                raise PackError(f"{self.name} neighbor {fields[0]} has a short summary row")
            peer, remote_as = fields[0], fields[2]
            if peer in neighbors:
                raise PackError(f"{self.name} neighbor {peer} has a duplicate summary row")
            if not remote_as.isdigit():
                raise PackError(
                    f"{self.name} could not read {BGP_SUMMARY}: "
                    f"neighbor {peer} has an invalid remote AS"
                )

            session_value = " ".join(fields[9:])
            if session_value.isdigit():
                state = "Established"
                prefixes = int(session_value)
            else:
                state = "Idle (Admin)" if session_value == "Idle (Admin)" else "Idle"
                prefixes = None

            neighbors[peer] = {
                "state": state,
                "remote_as": int(remote_as),
                "prefixes": prefixes,
                "age": ios_age(fields[8], state),
            }

        return {
            "local_as": int(local_as_match.group("local_as")),
            "neighbors": neighbors,
        }


PACK = IosPack()
