# SPDX-License-Identifier: GPL-3.0-or-later
"""BGP declarations and normalization for EOS.

`show running-config section router bgp` (`bgp.config`) is a configuration read under the
secret rule: `categories.bgp.project_config` keeps only the typed projection and drops
every other line while parsing, `neighbor X password ...` included, so no line, password
or key is stored. The section filter cannot be narrower: the neighbors of every VRF, their
remote AS and their activation are spread across the one router bgp block, its address
families and its `vrf X` sub-blocks. It is narrower than `section bgp`, which also prints
any other block with a line naming bgp (the arista.eos module's own test sample prints a
`router ospf` block that redistributes bgp); such blocks are skipped unread in any case.
"""
from __future__ import annotations

import json
import re
from typing import Any

from ansible_collections.converg.verify.plugins.plugin_utils import contract as c
from ansible_collections.converg.verify.plugins.plugin_utils.addresses import is_canonical_ip
from ansible_collections.converg.verify.plugins.plugin_utils.age import eos_age
from ansible_collections.converg.verify.plugins.plugin_utils.bindings.vrf_fields import vrf_key
from ansible_collections.converg.verify.plugins.plugin_utils.categories.bgp import (
    ACTIVATION_READ,
    CELL,
    CONFIG_READ,
    GROUP_MEMBER,
    GROUP_MEMBER_JUSTIFICATION,
    KNOWN_FAMILIES,
    NEIGHBOR_ACTIVATED,
    NEIGHBOR_NOT_ACTIVATED,
    BgpAddressFamilyAdapter,
    BgpGlobalAdapter,
    project_config,
    validate_activation,
    validate_config,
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
            raise PackError(f"duplicate JSON key (type {type(key).__name__})")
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


# The activation read prints a family key under a peer only when the peer is activated there.
_FAMILY_KEYS = {"ipv4Unicast": "ipv4_unicast", "ipv6Unicast": "ipv6_unicast"}
_PRINTED_FAMILY = re.compile(r"[A-Za-z0-9]{1,64}")
_WORD = re.compile(r"[A-Za-z]{1,32}")
_EMPTY_VRF = ("the device returned no VRF section: the VRF does not exist or BGP is disabled in it "
              "(EOS prints the same empty answer for both)")


def _activation(raw: str) -> dict | c.ParseResult:
    """Parse `show bgp summary [vrf X] | json`: every configured peer and its activated families."""
    try:
        payload = json.loads(raw, object_pairs_hook=_unique_object)
    except (TypeError, ValueError) as error:
        raise PackError(f"{PLATFORM.pack_name} could not read {ACTIVATION_READ}: "
                        "the device did not return valid JSON") from error
    vrfs = payload.get("vrfs") if isinstance(payload, dict) else None
    if vrfs == {}:
        return c.ParseResult({"vrf": None, "local_as": None, "peers": {}}, (
            c.Unreadable("", None, "cell_not_readable", _EMPTY_VRF, "P-E-BGP-vrf-empty"),))
    # A `vrf all` answer has a section per VRF; one sealed read answers one cell only.
    if not isinstance(vrfs, dict) or len(vrfs) != 1:
        raise PackError(f"{PLATFORM.pack_name} could not read {ACTIVATION_READ}: "
                        "the JSON must contain exactly one VRF section")
    name, section = next(iter(vrfs.items()))
    if not vrf_key(name) or not isinstance(section, dict) or section.get("vrf", name) != name:
        raise PackError(f"{PLATFORM.pack_name} could not read {ACTIVATION_READ}: the VRF section is invalid")
    try:
        local_as = _as_number(section["asn"], "local AS", PLATFORM.pack_name)
        peers = section["peers"]
    except KeyError as error:
        raise PackError(f"{PLATFORM.pack_name} could not read {ACTIVATION_READ}: "
                        f"the VRF section has no {error.args[0]} field") from error
    if not isinstance(peers, dict):
        raise PackError(f"{PLATFORM.pack_name} could not read {ACTIVATION_READ}: peers is not an object")
    return {"vrf": name, "local_as": local_as,
            "peers": {str(peer): _activated_peer(str(peer), data)
                      for peer, data in peers.items() if is_canonical_ip(peer)}}


def _activated_peer(peer: str, data: Any) -> dict:
    prefix = f"{PLATFORM.pack_name} could not read {ACTIVATION_READ}: neighbor {peer}"
    if not isinstance(data, dict):
        raise PackError(f"{prefix} is not an object")
    try:
        session, remote = data["peerState"], data["peerAsn"]
    except KeyError as error:
        raise PackError(f"{prefix} has no {error.args[0]} field") from error
    if not isinstance(session, str) or not _WORD.fullmatch(session):
        raise PackError(f"{prefix} has an invalid peerState")
    families = {}
    for key, value in data.items():
        if not isinstance(value, dict):
            continue
        if key in _FAMILY_KEYS:
            families[_FAMILY_KEYS[key]] = _family(prefix, key, value)
        elif _PRINTED_FAMILY.fullmatch(key) and key not in KNOWN_FAMILIES:
            # A family converg has no read for is kept by its printed name and never decoded.
            families[key] = {}
        else:
            raise PackError(f"{prefix} names a family that is not safe text")
    return {"remote_as": _as_number(remote, f"neighbor {peer} remote AS", PLATFORM.pack_name),
            "session": session, "families": families}


def _family(prefix: str, key: str, value: dict) -> dict:
    state = value.get("afiSafiState")
    counts = (value.get("nlrisReceived"), value.get("nlrisAccepted"))
    if (not isinstance(state, str) or not _WORD.fullmatch(state)
            or any(isinstance(count, bool) or not isinstance(count, int) or count < 0 for count in counts)):
        raise PackError(f"{prefix} has an invalid {key} family")
    return {"afi_safi_state": state, "nlris_received": counts[0], "nlris_accepted": counts[1]}


def _default_activation(raw):
    result = _activation(raw)
    if result.get("vrf") != "default":
        raise PackError(f"{PLATFORM.pack_name} could not read {ACTIVATION_READ}: the JSON has no default VRF section")
    return result


def vrf_parameter(value):
    return isinstance(value, str) and c.READ_PARAMETER_TOKEN.fullmatch(value) is not None and value != "all"


# Complete one-word statements accepted by the configuration projection.
# Sources: cisco.ios test_ios_bgp_global.py, arista.eos
# test_eos_bgp_address_family.py, and bgp_config/ios_no_default_ipv4.txt.
_CONFIG_SINGLE_WORDS = frozenset({"exit", "exit-address-family", "auto-summary", "graceful-restart"})


def _other_router_header(tokens):
    return (len(tokens) >= 2 and tokens[0] == "router"
            and re.fullmatch(r"[A-Za-z][A-Za-z0-9_-]*", tokens[1]) is not None and tokens[1] != "bgp")


def parse_config(raw: str) -> dict | c.ParseResult:
    """Project `show running-config section router bgp` to the typed configuration value, per VRF."""
    return project_config(raw, PLATFORM.pack_name, router_id=("router-id",), log_default=True,
                          vrf_name=vrf_key, single_words=_CONFIG_SINGLE_WORDS, other_router_header=_other_router_header)


CONFIG_COMMAND = "show running-config section router bgp"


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
    # One object per cell: a read answers the cell it declares. The answer lists every configured
    # peer of the VRF across all families, so the read enumerates each family cell of the VRF.
    *(c.Read(ACTIVATION_READ, c.Cell.from_dict({"vrf": "default", "afi": afi, "safi": "unicast"}),
             "show bgp summary | json", _default_activation, True,
             enumerates=True, key_domain=is_canonical_ip, schema=validate_activation) for afi in ("ipv4", "ipv6")),
    *(c.Read(ACTIVATION_READ, c.Cell.from_dict({"vrf": "{vrf}", "afi": afi, "safi": "unicast"}),
             "show bgp summary vrf {vrf} | json", _activation, True,
             enumerates=True, key_domain=is_canonical_ip, schema=validate_activation,
             parameters=("vrf",), domains={"vrf": vrf_parameter}) for afi in ("ipv4", "ipv6")),
    # One object per cell, one command for all: the block lists every neighbor of every VRF
    # with no key argument, so a neighbor it does not print in the cell's VRF is not
    # configured there and the read enumerates each cell. The decoder picks the VRF.
    c.Read(CONFIG_READ, CELL, CONFIG_COMMAND, parse_config, True,
           enumerates=True, key_domain=is_canonical_ip, schema=validate_config),
    *(c.Read(CONFIG_READ, c.Cell.from_dict({"vrf": "{vrf}", "afi": afi, "safi": "unicast"}),
             CONFIG_COMMAND, parse_config, True, enumerates=True, key_domain=is_canonical_ip,
             schema=validate_config, parameters=("vrf",), domains={"vrf": vrf_parameter})
      for afi in ("ipv4", "ipv6")),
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
        ("enabled", "state", "S-reader-state; S-timer; S-reset; S-grain; S-clock; S-snapshot",
         "idle", "peerState", "age" if read.witnesses else None),
    )
) + (c.Admission(
    "activated", "activated",
    "S-activation-family-key: show bgp summary prints a family key under a peer only when the peer "
    "is activated in that family, and lists every configured peer of the VRF",
    "tests/unit/fixtures/bgp_vrf/eos_activation_default.json",
    "show bgp summary [vrf <vrf>] | json / family key of the peer"), c.Admission(
    "vrfs", "configured_vrfs",
    "S-configured-vrf-blocks: the router bgp configuration lists every configured VRF block",
    "tests/unit/fixtures/bgp_config/eos_vrf_noif.txt",
    "show running-config section router bgp / vrf blocks"), c.Admission(
    GROUP_MEMBER, "configured_through", GROUP_MEMBER_JUSTIFICATION,
    "tests/unit/fixtures/eos_running_bgp_established.txt",
    f"{CONFIG_COMMAND} / neighbor peer group line"),)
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
        block=(),
        process_resets=frozenset({"router_id"}),
        vrf_list_key="vrfs",
        retirement_vrf_absence=True,
    ),
    "arista.eos.eos_bgp_address_family": BgpAddressFamilyAdapter(
        action="arista.eos.eos_bgp_address_family",
        neighbor_key="neighbor",
        identity_keys=("peer",),
        safi_default="unicast",
        safi_in_key=False,
        carries=("activate",),
        argspec_module=(
            "ansible_collections.arista.eos.plugins.module_utils.network.eos.argspec."
            "bgp_address_family.bgp_address_family"
        ),
        argspec_class="Bgp_afArgs",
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
    # The family summary omits a configured peer that is not activated in the family; the
    # activation read lists it, so the activation kinds read both and decode joins them.
    kind_reads={kind: (ACTIVATION_READ,) for kind in (NEIGHBOR_ACTIVATED, NEIGHBOR_NOT_ACTIVATED)},
)
