# SPDX-License-Identifier: GPL-3.0-or-later
"""BGP declarations and normalization for IOS."""
from __future__ import annotations

import re

from ansible_collections.converg.verify.plugins.plugin_utils import contract as c
from ansible_collections.converg.verify.plugins.plugin_utils.age import ios_age
from ansible_collections.converg.verify.plugins.plugin_utils.categories.bgp import (
    CELL,
    BgpGlobalAdapter,
)
from ansible_collections.converg.verify.plugins.plugin_utils.packs.base import PackError
from ansible_collections.converg.verify.plugins.plugin_utils.packs.ios import PLATFORM

BGP_SUMMARY = "bgp_summary"

_LOCAL_AS = re.compile(r"\blocal AS number (?P<local_as>\d+)\b")
_IPV4_ADDRESS = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")


def normalize(read_id: str, raw: str) -> dict:
    """Normalize one declared IOS-XE read."""
    if read_id != BGP_SUMMARY:
        raise PackError(f"{PLATFORM.pack_name} was asked for an unknown read {read_id!r}")
    return _summary(raw)


def _summary(raw: str) -> dict:
    text = raw or ""
    if not text.strip():
        return {"local_as": None, "neighbors": {}}

    local_as_match = _LOCAL_AS.search(text)
    if local_as_match is None:
        raise PackError(
            f"{PLATFORM.pack_name} could not read {BGP_SUMMARY}: "
            "the output has no local AS line"
        )

    neighbors: dict[str, dict] = {}
    for line in text.splitlines():
        fields = line.split()
        if not fields or _IPV4_ADDRESS.fullmatch(fields[0]) is None:
            continue

        if len(fields) < 10:
            raise PackError(f"{PLATFORM.pack_name} neighbor {fields[0]} has a short summary row")
        peer, remote_as = fields[0], fields[2]
        if peer in neighbors:
            raise PackError(f"{PLATFORM.pack_name} neighbor {peer} has a duplicate summary row")
        if not remote_as.isdigit():
            raise PackError(
                f"{PLATFORM.pack_name} could not read {BGP_SUMMARY}: "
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


READS = (
    c.FamilyRead(PLATFORM.platform, "bgp_summary", CELL, "show bgp ipv4 unicast summary",
                 True, True),
)
# Preconditions interpret the summary and never supply intent.
SUMMARY_PRECONDITIONS = "S-ios-ipv4-default: bgp default ipv4-unicast is on"
ADMISSIONS = tuple(
    c.Admission(attribute, field, read.platform,
                justification + "; " + SUMMARY_PRECONDITIONS,
                f"tests/unit/fixtures/ios_bgp_summary_{negative}.txt",
                f"{read.command} / {human}", witness)
    for read in READS
    for attribute, field, justification, negative, human, witness in (
        ("local_as", "local_as", "S-reader-local-as", "established", "local AS", None),
        ("remote_as", "remote_as", "S-reader-remote-as", "established", "peer AS", None),
        ("present", "present", "S-cell-membership", "no_neighbors", "neighbor row", None),
        ("ipv4_unicast", "present", "S-cell-membership", "no_neighbors", "neighbor row", None),
        ("enabled", "state", "S-reader-state; S-timer; S-reset; S-grain; S-clock; S-snapshot",
         "idle", "State/PfxRcd", "age" if read.witness_carrying else None),
    )
)
ADAPTERS = {
    "cisco.ios.ios_bgp_global": BgpGlobalAdapter(
        action="cisco.ios.ios_bgp_global",
        neighbor_key="neighbors",
        shutdown_is_dict=True,
        argspec_module=(
            "ansible_collections.cisco.ios.plugins.module_utils.network.ios.argspec."
            "bgp_global.bgp_global"
        ),
        argspec_class="Bgp_globalArgs",
    ),
}

BINDING = c.Binding("bgp", PLATFORM.platform, READS, ADMISSIONS, normalize, ADAPTERS)
