# SPDX-License-Identifier: GPL-3.0-or-later
"""BGP declarations and normalization for IOS.

`show running-config | section ^router bgp` (`bgp.config`) is a configuration read under
the secret rule: `categories.bgp.project_config` keeps only the typed projection and drops
every other line while parsing, `neighbor X password ...` included, so no line, password
or key is stored. The anchored filter prints the router bgp block and nothing else; it
cannot be narrower, because the neighbors, their remote AS and their activation are spread
across that one block and its address families. The block also holds the VRF address
families (`address-family ipv4 vrf X`); they describe other cells and are not read.

`show ip bgp neighbors P` (`bgp.neighbor_detail`) is read once per neighbor that an established
session claim or a no-shutdown-line claim names, in the default cell only, where every other IOS BGP
read is declared. While a graceful shutdown timer runs, the session stays Established and the running
configuration prints no shutdown line for the neighbor; only this read shows the timer (measured on
IOS XE 17.06.05). `categories.bgp.parse_neighbor_detail` keeps the neighbor's remote AS, its session
state and whether a timer runs, and drops every other line.
"""
from __future__ import annotations

import re

from ansible_collections.converg.verify.plugins.plugin_utils import contract as c
from ansible_collections.converg.verify.plugins.plugin_utils.addresses import (
    is_canonical_ip,
)
from ansible_collections.converg.verify.plugins.plugin_utils.age import ios_duration
from ansible_collections.converg.verify.plugins.plugin_utils.categories.bgp import (
    CELL,
    CLEARED_JUSTIFICATION,
    CLEARED_MARK,
    CONFIG_READ,
    DETAIL_KINDS,
    DETAIL_PLATFORMS,
    GRACEFUL_JUSTIFICATION,
    GRACEFUL_MARK,
    GROUP_MEMBER,
    GROUP_MEMBER_JUSTIFICATION,
    NEIGHBOR_DETAIL_READ,
    PROCESS_RESETS,
    BgpGlobalAdapter,
    parse_as_number,
    parse_neighbor_detail,
    project_config,
    validate_config,
    validate_neighbor_detail,
    validate_summary,
)
from ansible_collections.converg.verify.plugins.plugin_utils.packs.base import PackError
from ansible_collections.converg.verify.plugins.plugin_utils.packs.ios import PLATFORM

BGP_SUMMARY = "bgp.summary"
AGE = c.WitnessSource(
    "age", c.WitnessKind.DURATION, "ios_duration",
    certified=(
        c.Certified(1, 0, 86400, c.FieldIn("state", {"Established"}), "established_duration"),
        c.Certified(3600, 86400, 604800, c.FieldIn("state", {"Established"}), "established_duration"),
    ),
    vacuous="never_established",
    resets_on=("clear ip bgp", "process restart", "device reload"),
    resets_on_leaving=True,
)


def _age(rendering, state):
    seconds, grain, never = ios_duration(rendering)
    age = {"seconds": seconds, "granularity_seconds": grain,
           "semantics": ("never_established" if never else
                         "established_duration" if state == "Established" else "since_last_established"),
           "basis": AGE.basis, "transition_epoch": None}
    age["certified"] = AGE.entry_for(age, {"state": state}) is not None
    return age


_LOCAL_AS = re.compile(r"\blocal AS number (?P<local_as>\S+)")
_IPV4_ADDRESS = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")


def _summary(raw: str) -> dict:
    text = raw or ""
    if not text.strip():
        return {"local_as": None, "neighbors": {}, "local_as_unreadable": "empty_ios_summary"}

    local_as_match = _LOCAL_AS.search(text)
    if local_as_match is None:
        raise PackError(
            f"{PLATFORM.pack_name} could not read {BGP_SUMMARY}: "
            "the output has no local AS line"
        )

    local_as = parse_as_number(local_as_match.group("local_as"))
    if local_as is None:
        raise PackError(f"{PLATFORM.pack_name} could not read {BGP_SUMMARY}: invalid local AS")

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
        remote_as = parse_as_number(remote_as)
        if remote_as is None:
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
            "raw_state": session_value,
            "remote_as": remote_as,
            "prefixes": prefixes,
            "age": _age(fields[8], state),
        }

    return {
        "local_as": local_as,
        "neighbors": neighbors,
    }


# Complete one-word statements accepted by the configuration projection.
# Sources: cisco.ios test_ios_bgp_global.py, arista.eos
# test_eos_bgp_address_family.py, and bgp_config/ios_no_default_ipv4.txt.
_CONFIG_SINGLE_WORDS = frozenset({"exit", "exit-address-family", "auto-summary", "graceful-restart"})


def _other_router_header(tokens):
    return False


def parse_config(raw: str) -> dict | c.ParseResult:
    """Project `show running-config | section ^router bgp` to the typed configuration value."""
    return project_config(raw, PLATFORM.pack_name, router_id=("bgp", "router-id"), log_default=False,
                          single_words=_CONFIG_SINGLE_WORDS, other_router_header=_other_router_header)


CONFIG_COMMAND = "show running-config | section ^router bgp"
SUMMARY_READS = (
    c.Read("bgp.summary", CELL, "show bgp ipv4 unicast summary",
           _summary, True, ("age",), enumerates=True, key_domain=is_canonical_ip, schema=validate_summary),
)
DETAIL_COMMAND = "show ip bgp neighbors {peer}"


def _ipv4_peer(value):
    return is_canonical_ip(value) and "." in value


# A lookup by the claim's own neighbor: it never proves that a neighbor is absent.
DETAIL_READ = c.Read(NEIGHBOR_DETAIL_READ, CELL, DETAIL_COMMAND, parse_neighbor_detail, True,
                     enumerates=False, key_domain=is_canonical_ip, schema=validate_neighbor_detail,
                     parameters=("peer",), domains={"peer": _ipv4_peer}, sources={"peer": "key"})
# The block lists every neighbor the default VRF configures, with no key argument, so a
# neighbor it does not print is not configured: the read enumerates its cell.
READS = SUMMARY_READS + (
    c.Read(CONFIG_READ, CELL, CONFIG_COMMAND, parse_config, True,
           enumerates=True, key_domain=is_canonical_ip, schema=validate_config),
    DETAIL_READ,
)
# Preconditions interpret the summary and never supply intent.
SUMMARY_PRECONDITIONS = "S-ios-ipv4-default: bgp default ipv4-unicast is on"
ADMISSIONS = tuple(
    c.Admission(attribute, field,
                justification + "; " + SUMMARY_PRECONDITIONS,
                f"tests/unit/fixtures/ios_bgp_summary_{negative}.txt",
                f"{read.command} / {human}", witness)
    for read in SUMMARY_READS
    for attribute, field, justification, negative, human, witness in (
        ("local_as", "local_as", "S-reader-local-as", "established", "local AS", None),
        ("remote_as", "remote_as", "S-reader-remote-as", "established", "peer AS", None),
        ("present", "present", "S-cell-membership", "no_neighbors", "neighbor row", None),
        ("enabled", "state", "S-reader-state; S-timer; S-reset; S-grain; S-clock; S-snapshot",
         "idle", "State/PfxRcd", "age" if read.witnesses else None),
    )
) + (
    c.Admission(GROUP_MEMBER, "configured_through", GROUP_MEMBER_JUSTIFICATION,
                "tests/unit/fixtures/ios_running_bgp_established.txt",
                f"{CONFIG_COMMAND} / neighbor peer-group line"),
    c.Admission(GRACEFUL_MARK, "configured_through", GRACEFUL_JUSTIFICATION,
                "tests/unit/fixtures/ios_running_bgp_established.txt",
                f"{CONFIG_COMMAND} / neighbor lines; no shutdown line prints while a graceful timer runs"),
    c.Admission(CLEARED_MARK, "shutdown_line", CLEARED_JUSTIFICATION,
                "tests/unit/fixtures/bgp_config/ios_shutdown_graceful.txt",
                f"{CONFIG_COMMAND} / neighbor shutdown line"),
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
        block=("vrf",),
        process_resets=PROCESS_RESETS,
    ),
}

BINDING = c.Binding("bgp", PLATFORM.platform, READS, ADMISSIONS, ADAPTERS, witnesses=(AGE,),
                    kind_reads={kind: (NEIGHBOR_DETAIL_READ,) for kind in DETAIL_KINDS
                                if PLATFORM.platform in DETAIL_PLATFORMS},
                    kind_fields={kind: ("graceful_timer", "detail_state") for kind in DETAIL_KINDS
                                 if PLATFORM.platform in DETAIL_PLATFORMS})
