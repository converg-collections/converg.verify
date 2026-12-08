# SPDX-License-Identifier: GPL-3.0-or-later
"""BGP adapters, declarations, certified facts, and obligation derivation."""

from __future__ import annotations

import hashlib
import ipaddress
import re
from collections.abc import Mapping
from dataclasses import replace
from types import MappingProxyType
from typing import Any

from ansible_collections.converg.verify.plugins.plugin_utils import engine, packs
from ansible_collections.converg.verify.plugins.plugin_utils.adapting import (
    AdapterFieldError,
    UnclaimedReasons,
    _argspec_alias_paths,
    coverage_paths,
)
from ansible_collections.converg.verify.plugins.plugin_utils.addresses import is_canonical_ip
from ansible_collections.converg.verify.plugins.plugin_utils.contract import SubjectKey
from ansible_collections.converg.verify.plugins.plugin_utils.coverage import spellable_path
from ansible_collections.converg.verify.plugins.plugin_utils.evidence_text import UNSAFE_MESSAGE
from ansible_collections.converg.verify.plugins.plugin_utils.obligations import (
    ObligationDerivationError,
    ObligationIdCollision,
)
from ansible_collections.converg.verify.plugins.plugin_utils.packs.base import PackError
from ansible_collections.converg.verify.plugins.plugin_utils.packs.interface_blocks import (
    IOS as IOS_PLATFORM,
)
from ansible_collections.converg.verify.plugins.plugin_utils.timing import finite_nonnegative

PROCESS_PRESENT = "bgp.process.present"
NEIGHBOR_CONFIGURED = "bgp.neighbor.configured"
NEIGHBOR_ABSENT = "bgp.neighbor.absent"
NEIGHBOR_ACTIVATED = "bgp.neighbor.activated"
NEIGHBOR_NOT_ACTIVATED = "bgp.neighbor.not_activated"
SESSION_ESTABLISHED = "bgp.session.established"
SESSION_ADMIN_DOWN = "bgp.session.admin_down"
SESSION_NOT_ESTABLISHED = "bgp.session.not_established"
NEIGHBOR_UNNAMED_ABSENT = "bgp.neighbor.unnamed_absent"
NEIGHBOR_NO_SHUTDOWN_LINE = "bgp.neighbor.no_shutdown_line"
VRF_UNNAMED_ABSENT = "bgp.vrf.unnamed_absent"
CONFIGURED_THROUGH = frozenset({"neighbor_lines", "peer_group", "activation_only"})

INITIAL_WAIT_SECONDS = 5
SAMPLE_INTERVAL_SECONDS = 5
DEVICE_DEADLINE_SECONDS = 120
READ_TIMEOUT_SECONDS = 30

# For a merged neighbor, silence about shutdown means the neighbor must come up.
# Derivation is the boundary where preserved tri-state intent becomes a concrete claim.
_SESSION_KIND_BY_ENABLED = {
    None: SESSION_ESTABLISHED,
    True: SESSION_ESTABLISHED,
    False: SESSION_ADMIN_DOWN,
}


def _identifier(device: str, kind: str, peer: str, cell=None) -> str:
    encoded = b"".join(
        len(part.encode()).to_bytes(8, "big") + part.encode()
        for part in (device, repr((cell or CELL).dimensions), kind, peer)
    )
    digest = hashlib.sha256(encoded).hexdigest()
    return digest[:16]


def _make(
    device: str,
    kind: str,
    peer: str,
    expected: dict,
    cell=None,
):
    from ansible_collections.converg.verify.plugins.plugin_utils.records import Obligation

    missing = [field for field, value in expected.items() if value is None]
    if missing:
        raise ObligationDerivationError(
            f"cannot derive {kind} for {device} neighbor {peer}: "
            f"expected field(s) {', '.join(missing)} are absent"
        )
    from dataclasses import replace

    item = Obligation(
        obligation_id=_identifier(device, kind, peer, cell),
        device=device,
        kind=kind,
        peer=peer,
        expected=expected,
        cell=cell or CELL,
        category=CATEGORY.name,
    )
    return replace(item, rows=rows_for(item)) if kind not in {NEIGHBOR_ABSENT, SESSION_NOT_ESTABLISHED} else item


def _replaced_by_global(intent):
    """Whether a global block rewrite reached this subject."""
    return intent.block is not None


GROUP_MEMBER = "remote_as_from_peer_group"
# Each binding admits the marker so a member can be named; no claim kind reads it.
GROUP_MEMBER_JUSTIFICATION = (
    "S-group-member-unclaimed: marks a neighbor that takes its remote AS from a peer group; "
    "converg derives no claim from it; the router bgp configuration prints its membership line")


def _group_member(intent):
    """Whether the run wrote this neighbor as a peer group member without a remote AS of its own.

    The neighbor then takes its remote AS from the group, which converg does not read yet.
    Once any task of the run writes it this way, converg claims nothing about the neighbor.
    """
    return intent.get(GROUP_MEMBER) is True


NO_REMOTE_AS = "remote_as_not_named"
REPLACED_NO_REMOTE_AS = "remote_as_reset_by_replace"
NOT_ACTIVATED = "not_activated_in_family"
# An address family entry that does not set activate: converg's claim for such an entry is its
# activation, so the entry claims nothing. Its leaves take this reason only when they were verified.
NO_ACTIVATION = "activation_not_named"
# A value a later task of the run replaced: a rewrite that retired the neighbor (also when a later
# task writes it again), or a later value or reset of the same leaf. The final state is claimed
# from the later task.
SUPERSEDED = "superseded_by_later_task"
# A value a later entry of the same task replaced: two entries name one neighbor and the later
# one writes or resets the same leaf. Composition keeps the later entry's value.
LATER_ENTRY = "superseded_by_later_entry"
# An IOS neighbor entry whose shutdown names `graceful`, unless `set` is false. The module then
# sends `neighbor X shutdown graceful N`, and the session may stay up for N seconds, past the
# observation deadline. converg does not verify a graceful shutdown yet.
GRACEFUL = "graceful_shutdown"
GRACEFUL_MARK = "shutdown_graceful"
# The `enabled` value a graceful entry writes. Like any shutdown setting, a later setting or reset
# replaces this value, and it replaces an earlier one. No session claim is made from it. The
# graceful line itself is kept by GRACEFUL_MARK below, which a later setting does not always clear.
GRACEFUL_STATE = "graceful"
# The module's parser does not read a graceful line back, so a later `set: false`, a later entry
# without a shutdown setting and a replaced rewrite that names the neighbor send nothing for it.
# GRACEFUL_MARK, as an attribute, keeps what removes the line: a graceful entry writes true, an
# IOS `set: true` entry writes false (the module sends a plain `neighbor X shutdown` over it) when
# every neighbor entry of its task writes `shutdown.set: true`, and a rewrite without the neighbor
# retires the subject. Nothing else writes or resets it.
GRACEFUL_JUSTIFICATION = (
    "S-graceful-unclaimed: marks a neighbor the run shut down gracefully and no later task cleared; "
    "converg derives no session claim from it; while the timer runs the router bgp configuration prints no "
    "shutdown line for the neighbor, and after it a plain shutdown line")


def _graceful(intent):
    """Whether the run leaves a graceful shutdown on this neighbor."""
    return intent.enabled == GRACEFUL_STATE or intent.get(GRACEFUL_MARK) is True


# Written by an IOS entry with `shutdown.set: false`. The module sends nothing for a graceful line it
# cannot read, also one the device held before the run, and the session can stay Established until
# the line's timer ends. So when the final setting is that false, the run also claims, from the
# configuration read, that the neighbor holds no shutdown line of any form. Only ever true. Like
# presence, it says what the run wrote for the subject, so it is never a reset gap. The final value
# of `enabled` decides whether it applies.
CLEARED_MARK = "shutdown_cleared"
CLEARED_JUSTIFICATION = (
    "S-shutdown-cleared: marks a neighbor an IOS task wrote with shutdown set false; converg claims that "
    "the router bgp configuration prints no shutdown line for it, plain or graceful")


def _shutdown_cleared(intent):
    """Whether the final shutdown setting is an IOS `set: false`, which needs the configuration too."""
    return intent.enabled is True and intent.get(CLEARED_MARK) is True


def _session_withheld(intent):
    """Why a neighbor gets no session claim, or None when it gets one.

    Without a remote AS, a named shutdown setting is claimed from the session state alone. A
    global replaced task strips the remote AS the device held, so what remains depends on the
    device's earlier configuration and converg claims no session state for it. A graceful
    shutdown takes the session down only after its timer, so no session state is true at once.
    """
    if intent.remote_as is None:
        if intent.enabled is None:
            return NO_REMOTE_AS
        if _replaced_by_global(intent):
            return REPLACED_NO_REMOTE_AS
    if _graceful(intent):
        return GRACEFUL
    return None


def _shutdown_unclaimed(intent):
    """Why the shutdown leaf of a neighbor converg claims has no session claim behind it.

    Besides the reasons above, a neighbor not activated in the family gets no session claim,
    with or without a remote AS: the family summary does not list it, so the read cannot show
    its session state. Its remote AS and activation claims stay.
    """
    if intent.activated is False:
        return NOT_ACTIVATED
    return _session_withheld(intent)


def unclaimed_reason(intent):
    """Why converg claims nothing about this neighbor, or None when it makes its claims.

    A member without a remote AS takes it from a peer group. A neighbor whose composed intent
    names no remote AS and no activation has a claim only from a shutdown setting under
    merged, and none when that setting is graceful. Each of them stays named, so a rewrite
    never claims them absent.
    """
    if not intent.peer:
        return None
    if _group_member(intent):
        return GROUP_MEMBER
    if intent.present is True and intent.activated is None and intent.remote_as is None:
        return _session_withheld(intent)
    return None


def _lost(intents):
    """Each neighbor subject converg claims nothing about, with its reason."""
    return {item.subject: reason for item in intents if item.category == CATEGORY.name
            for reason in (unclaimed_reason(item),) if reason is not None}


def _reached_cells(intents):
    cells = {(intent.device, intent.cell) for intent in intents
             if _replaced_by_global(intent) and unclaimed_reason(intent) is None}
    return sorted(cells, key=lambda item: (item[0], item[1] != CELL, item[1]))


def _unnamed_absent(intents):
    """One absence claim per cell a global replaced expression reached.

    The claim excludes every neighbor the run names in the cell's VRF on that device, in any
    family, so it never contradicts a claim the run makes about a named neighbor. A peer group
    member without a remote AS is named too: the module keeps it, so it is never claimed absent.
    """
    for device, cell in _reached_cells(intents):
        vrf = cell.to_dict().get("vrf")
        named = sorted({intent.peer for intent in intents
                        if intent.peer and intent.device == device and intent.cell.to_dict().get("vrf") == vrf})
        expected = {"named": tuple(named)}
        if any(intent.device == device and intent.block == () for intent in intents):
            expected["explain_configured_through"] = True
        yield _make(device, NEIGHBOR_UNNAMED_ABSENT, "", expected, cell)


def _unnamed_vrfs(intents):
    for intent in intents:
        if intent.peer or intent.cell != CELL or intent.block is None or intent.get("vrfs") is None:
            continue
        named = intent.get("vrfs") | {item.cell.to_dict()["vrf"] for item in intents if item.device == intent.device}
        yield _make(intent.device, VRF_UNNAMED_ABSENT, "", {"named": tuple(sorted(named))})


def omega(intents, identifier=None):
    """Derive every summary-answerable obligation implied by the intent."""
    derived, shutdown_lines = [], []
    by_id = {}
    local_as_by_device: dict[str, int] = {}

    for intent in intents:
        dimensions = intent.cell.to_dict()
        if (set(dimensions) != set(CATEGORY.cells) or dimensions.get("afi") not in {"ipv4", "ipv6"}
                or dimensions.get("safi") != "unicast"):
            raise ObligationDerivationError("BGP has no certified read for this cell")
        if unclaimed_reason(intent) is not None:
            continue
        # An address family task names the neighbor by its activation alone; the
        # activation read lists only configured neighbors, so that statement implies presence.
        if intent.peer and intent.present is None and intent.activated is None:
            raise ObligationDerivationError(
                f"intent for {intent.device} neighbor {intent.peer} does not say whether "
                "the neighbor must be present"
            )
        if intent.present is False:
            continue
        if intent.local_as is None:
            raise ObligationDerivationError(
                f"intent for {intent.device} neighbor {intent.peer} has no local_as"
            )
        existing_local_as = local_as_by_device.get(intent.device)
        if existing_local_as is not None and existing_local_as != intent.local_as:
            raise ObligationDerivationError(
                f"conflicting local_as for {intent.device}: "
                f"{existing_local_as} and {intent.local_as}"
            )
        local_as_by_device[intent.device] = intent.local_as

    def add(item, into=None) -> None:
        existing = by_id.get(item.obligation_id)
        if existing is None:
            by_id[item.obligation_id] = item
            (derived if into is None else into).append(item)
            return
        if existing != item:
            raise ObligationIdCollision(
                f"obligation id {item.obligation_id} identifies both "
                f"{existing.kind} for {existing.device} neighbor {existing.peer} and "
                f"{item.kind} for {item.device} neighbor {item.peer}"
            )

    # Configuration claims precede summary claims. Preservation reads the last claim
    # in each cell, including a reached cell with no named neighbor.
    for item in _unnamed_absent(intents):
        add(item)
    for item in _unnamed_vrfs(intents):
        add(item)
    process_devices = set(_reached_cells(intents))
    for device, cell in _reached_cells(intents):
        add(_make(device, PROCESS_PRESENT, "", {"local_as": local_as_by_device[device]}, cell))
    for intent in intents:
        if not intent.peer:
            continue
        if unclaimed_reason(intent) is not None:
            # Named in the unnamed-neighbor claim above; no claim of its own.
            continue
        if intent.present is False:
            # Merged-only adapters always set present=True, so removal cannot reach here.
            # The current address-family summary cannot distinguish an absent neighbor
            # from a configured neighbor that is not activated in that address family.
            # This branch must gain a stronger read before deleted intent is supported.
            add(_make(intent.device, NEIGHBOR_ABSENT, intent.peer, {}, intent.cell))
            add(
                _make(
                    intent.device,
                    SESSION_NOT_ESTABLISHED,
                    intent.peer,
                    {},
                    intent.cell,
                )
            )
            continue

        if (intent.device, intent.cell) not in process_devices:
            add(
                _make(
                    intent.device,
                    PROCESS_PRESENT,
                    "",
                    {"local_as": local_as_by_device[intent.device]},
                    intent.cell,
                )
            )
            process_devices.add((intent.device, intent.cell))
        if intent.activated is False:
            # Configured but not activated in this family. The family summary does not list
            # such a peer, so its configuration and remote AS are verified on the activation
            # read, by this obligation. The session's fate depends on other families, so no
            # session claim belongs to this subject.
            add(_make(intent.device, NEIGHBOR_NOT_ACTIVATED, intent.peer,
                      {} if intent.remote_as is None else {"remote_as": intent.remote_as}, intent.cell))
            continue
        if intent.remote_as is not None:
            add(
                _make(
                    intent.device,
                    NEIGHBOR_CONFIGURED,
                    intent.peer,
                    {"remote_as": intent.remote_as},
                    intent.cell,
                )
            )
        if intent.activated is True:
            add(_make(intent.device, NEIGHBOR_ACTIVATED, intent.peer, {}, intent.cell))
        if _session_withheld(intent) is not None:
            # An activation statement alone never claims a session it was not told about.
            continue

        session_kind = _SESSION_KIND_BY_ENABLED[intent.enabled]
        if session_kind == SESSION_ESTABLISHED and _shutdown_cleared(intent):
            add(_make(intent.device, NEIGHBOR_NO_SHUTDOWN_LINE, intent.peer,
                      _detail_expected(intent, NEIGHBOR_NO_SHUTDOWN_LINE), intent.cell), shutdown_lines)
        # Without a remote AS the claim is the session state alone; it never states a remote AS.
        expected = (
            {"remote_as": intent.remote_as}
            if session_kind in {SESSION_ESTABLISHED, SESSION_ADMIN_DOWN} and intent.remote_as is not None
            else {}
        )
        expected.update(_detail_expected(intent, session_kind))
        add(
            _make(
                intent.device,
                session_kind,
                intent.peer,
                expected,
                intent.cell,
            )
        )

    # Configuration claims, so they follow the other configuration claims and precede every summary claim.
    first_summary = sum(item.kind in {NEIGHBOR_UNNAMED_ABSENT, VRF_UNNAMED_ABSENT} for item in derived)
    derived[first_summary:first_summary] = shutdown_lines
    return derived


def _detail_expected(intent, kind):
    """`{"graceful_timer": "none"}` when the intent's platform joins the neighbor detail read to this kind.

    `DETAIL_PLATFORMS` is the one declaration: the binding of each such platform derives its kind
    reads from it, so a claim never expects a field no sealed read gives. On IOS the session claim and
    the no-shutdown-line claim then also need the detail to show no running graceful shutdown timer,
    and a session state that agrees with the claim (see rows_for).
    """
    joined = kind in DETAIL_KINDS and getattr(intent, "platform", None) in DETAIL_PLATFORMS
    return {"graceful_timer": "none"} if joined else {}


def for_device(items, device):
    """Select obligations for one device without changing their order."""
    return [item for item in items if item.device == device]


from ansible_collections.converg.verify.plugins.plugin_utils import contract as c

CELL = c.Cell((("vrf", "default"), ("afi", "ipv4"), ("safi", "unicast")))
_CONFIG_VRF = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}")


def _asn(value):
    return type(value) is int and 0 <= value <= (1 << 32) - 1


def _admitted_vrf(value):
    return isinstance(value, str) and _CONFIG_VRF.fullmatch(value) is not None


def _boolean(value):
    return type(value) is bool


FIELDS = (
    c.FactField("key", c.Role.KEY, lambda v: isinstance(v, str)),
    c.FactField("local_as", c.Role.CONFIG, lambda v: v is None or _asn(v)),
    c.FactField("remote_as", c.Role.CONFIG, _asn, optional=True),
    c.FactField("present", c.Role.CONFIG, _boolean),
    c.FactField("activated", c.Role.CONFIG, _boolean, optional=True),
    c.FactField("configured_through", c.Role.CONFIG, optional=True, values=CONFIGURED_THROUGH),
    # The configuration read's shutdown line for a neighbor: none, a plain one, or a graceful one.
    c.FactField("shutdown_line", c.Role.CONFIG, optional=True, values={"none", "plain", "graceful"}),
    c.FactField("configured_vrfs", c.Role.CONFIG,
                lambda value: isinstance(value, tuple) and all(
                    isinstance(name, str) and _CONFIG_VRF.fullmatch(name) for name in value), optional=True),
    c.FactField("state", c.Role.STATE, optional=True, values={"Established", "Idle", "Idle (Admin)"}),
    # From the IOS neighbor detail read only: whether a graceful shutdown timer runs, and the session
    # state the same detail prints, so a claim never joins a detail taken after the session changed.
    c.FactField("graceful_timer", c.Role.STATE, optional=True, values={"running", "none"}),
    c.FactField("detail_state", c.Role.STATE, optional=True, values={"Established", "Idle", "Idle (Admin)"}),
    c.FactField("prefixes", c.Role.COUNTER, lambda v: v is None or type(v) is int, True),
    c.FactField("age", c.Role.WITNESS, lambda v: v is None or isinstance(v, Mapping), True),
)


def _declared(name):
    return next(field for field in FIELDS if field.name == name)


ACTIVATION_READ = "bgp.activation"
CONFIG_READ = "bgp.config"
# `show ip bgp neighbors P` on IOS. While a graceful shutdown timer runs, the session stays Established
# and the running configuration prints no shutdown line for the neighbor; only this read shows the timer
# (measured on IOS XE 17.06.05). The claim kinds that read it are a platform addition (kind_reads).
NEIGHBOR_DETAIL_READ = "bgp.neighbor_detail"
DETAIL_KINDS = (SESSION_ESTABLISHED, NEIGHBOR_NO_SHUTDOWN_LINE)
# The platforms whose claims of those kinds also read the neighbor detail. Each one's binding declares
# the read and derives its kind reads from this set (bindings/ios_bgp.py).
DETAIL_PLATFORMS = frozenset({IOS_PLATFORM})
_FAMILY_NAMES = {"ipv4": "IPv4 unicast", "ipv6": "IPv6 unicast"}


def _whole_part(unreadable, read_id):
    return next((part for part in (unreadable or {}).get(read_id, ())
                 if part.key == "" and part.fields is None), None)


def decode(device, values, cell=CELL, unreadable=None):
    if CONFIG_READ in values:
        if "bgp.summary" in values:
            raise ValueError("BGP configuration is decoded alone, never joined to the session summary")
        return _join_detail(configuration_family(device, values[CONFIG_READ], cell, unreadable), values,
                            "the router bgp configuration")
    value = values["bgp.summary"]
    if not isinstance(value, Mapping) or not isinstance(value.get("neighbors"), Mapping):
        raise TypeError("the normalized observation has no neighbors mapping")
    activation = values.get(ACTIVATION_READ)
    whole = _whole_part(unreadable, "bgp.summary") or (
        _whole_part(unreadable, ACTIVATION_READ) if activation is not None else None)
    if whole is not None:
        return c.FamilyFacts((), replace(process_fact(device, value, cell), unreadable=frozenset({"*"}),
                                         unreadable_reasons={"*": whole.reason}),
                             enumerated=False)
    if value.get("vrf", "default") != cell.to_dict().get("vrf"):
        raise ValueError("BGP read VRF differs from the requested cell")
    peers = _activation_peers(value, activation, cell)
    records = []
    for peer, neighbor in value["neighbors"].items():
        if not CATEGORY.key_domain(peer) or not isinstance(neighbor, Mapping):
            raise ValueError("invalid normalized neighbor key or record")
        state, prefixes = neighbor.get("state"), neighbor.get("prefixes")
        if state not in _declared("state").values:
            raise ValueError(f"normalized neighbor {peer} has invalid state (type {type(state).__name__})")
        if state == "Established" and type(prefixes) is not int:
            raise ValueError(f"normalized Established neighbor {peer} has invalid prefixes")
        if state in {"Idle", "Idle (Admin)"} and prefixes is not None:
            raise ValueError(f"normalized Idle neighbor {peer} has nonempty prefixes")
        joined = peers.pop(peer, None) if peers is not None else None
        if joined is not None and joined["remote_as"] != neighbor.get("remote_as"):
            raise ValueError(f"BGP reads disagree on the remote AS of neighbor {peer}")
        records.append(
            c.FactRecord(
                c.SubjectKey(device, cell, peer), FIELDS,
                {"key": peer, "local_as": value.get("local_as"), "present": True,
                 "remote_as": neighbor.get("remote_as"), "state": state, "prefixes": prefixes,
                 "age": neighbor.get("age"),
                 # A row in the family summary means the peer is activated in that family.
                 "activated": joined["activated"] if joined is not None else True},
            )
        )
    afi = cell.to_dict().get("afi")
    family = _FAMILY_NAMES.get(afi, afi)
    for peer, joined in (peers or {}).items():
        # Configured in the VRF but not listed in the family summary: EOS lists session
        # state per family only for activated peers, so the state is unreadable here.
        records.append(
            c.FactRecord(
                c.SubjectKey(device, cell, peer), FIELDS,
                {"key": peer, "local_as": value.get("local_as"), "present": True,
                 "remote_as": joined["remote_as"], "prefixes": None, "age": None,
                 "activated": joined["activated"]},
                unreadable=frozenset({"state"}), unreadable_reasons={"state": "session_state"},
                unreadable_text={"state": f"not listed in the {family} summary; EOS lists session "
                                          "state per family only for activated peers"},
            )
        )
    return _join_detail(c.FamilyFacts(tuple(records), process_fact(device, value, cell)), values, "the session summary")


# Why a neighbor's detail fields are unreadable, by the detail value or the join problem.
_DETAIL_TEXT = {
    "unknown_line": ("the neighbor detail of {peer} prints a shutdown line converg does not know, so converg "
                     "cannot tell whether a graceful shutdown timer runs"),
    "incomplete": ("the neighbor detail of {peer} is not a complete record in the form converg reads, so "
                   "converg cannot tell whether a graceful shutdown timer runs"),
    "not_described": ("the neighbor detail read did not describe neighbor {peer} in the form converg reads, so "
                      "converg cannot tell whether a graceful shutdown timer runs"),
    "remote_as": ("the neighbor detail of {peer} shows remote AS {detail}, but {other} shows {joined}, so "
                  "converg cannot join the two reads"),
}


def _sealed_details(values):
    """Each neighbor a detail read of the group was sealed for, with the record the read printed for it.

    The neighbor comes from the sealed read's own parameter, never from the output. The record is None
    when the output describes no neighbor, or another one.
    """
    reads = getattr(values, "reads", None)
    if reads is None:
        value = values.get(NEIGHBOR_DETAIL_READ)
        return {} if value is None else dict(value["neighbors"])
    found = {}
    for reference, read in reads.items():
        if read.read_id != NEIGHBOR_DETAIL_READ:
            continue
        peer, printed = read.parameters.get("peer"), values.instances[reference]["neighbors"]
        found[peer] = printed.get(peer) if set(printed) <= {peer} else None
    return found


def _join_detail(family, values, other):
    """Add the neighbor detail's timer and session state to the sealed neighbor's record.

    Only a record the summary or the configuration already holds is joined: the detail is a lookup by
    key and never proves that a neighbor is configured. A record the detail cannot give is unreadable,
    with a sentence that names the cause. A remote AS that differs between the two reads leaves both
    detail fields unreadable.
    """
    details = _sealed_details(values)
    if not details:
        return family
    joined = []
    for fact in family.records:
        peer = fact.subject.key
        if peer not in details:
            joined.append(fact)
            continue
        detail, problems = details[peer], {}
        if detail is None:
            problems = dict.fromkeys(("graceful_timer", "detail_state"), _DETAIL_TEXT["not_described"].format(peer=peer))
        elif "remote_as" in fact.values and fact.values["remote_as"] != detail["remote_as"]:
            problems = dict.fromkeys(("graceful_timer", "detail_state"), _DETAIL_TEXT["remote_as"].format(
                peer=peer, detail=detail["remote_as"], other=other, joined=fact.values["remote_as"]))
        else:
            timer = detail["graceful_timer"]
            if timer not in {"running", "none"}:
                problems["graceful_timer"] = _DETAIL_TEXT[timer].format(peer=peer)
            if "state" not in detail:
                problems["detail_state"] = _DETAIL_TEXT.get(timer, _DETAIL_TEXT["incomplete"]).format(peer=peer)
        added = {
            name: value for name, value in (
                ("graceful_timer", (detail or {}).get("graceful_timer")),
                ("detail_state", (detail or {}).get("state")),
            )
            if name not in problems
        }
        joined.append(replace(
            fact, values={**fact.values, **added}, unreadable=fact.unreadable | set(problems),
            unreadable_reasons={**fact.unreadable_reasons, **dict.fromkeys(problems, "field_unreadable")},
            unreadable_text={**fact.unreadable_text, **problems}))
    return replace(family, records=tuple(joined))


def _activation_peers(summary, activation, cell):
    """Each peer the activation read lists, with its remote AS and its activation in the cell.

    None when the group has no activation read (IOS, and EOS kinds that read the family
    summary only). The family key is the cell's own: the read prints it only for a peer
    activated in that family.
    """
    if activation is None:
        return None
    if not isinstance(activation, Mapping) or not isinstance(activation.get("peers"), Mapping):
        raise TypeError("the normalized activation read has no peers mapping")
    dimensions = cell.to_dict()
    if activation.get("vrf") != dimensions.get("vrf"):
        raise ValueError("BGP activation read VRF differs from the requested cell")
    if summary.get("local_as") is not None and activation.get("local_as") != summary.get("local_as"):
        raise ValueError("BGP reads disagree on the local AS")
    family = f"{dimensions.get('afi')}_{dimensions.get('safi')}"
    peers = {}
    for peer, data in activation["peers"].items():
        if not CATEGORY.key_domain(peer) or not isinstance(data, Mapping) or not _asn(data.get("remote_as")):
            raise ValueError("invalid normalized activation peer key or record")
        families = data.get("families")
        if not isinstance(families, Mapping):
            raise TypeError(f"normalized activation peer {peer} has no families mapping")
        peers[peer] = {"remote_as": data["remote_as"], "activated": family in families}
    return peers


def process_fact(device, value, cell=CELL):
    unreadable = value.get("local_as_unreadable") == "empty_ios_summary"
    return c.FactRecord(c.SubjectKey(device, cell, ""), FIELDS,
                        {"key": "", "local_as": value.get("local_as"), "present": True},
                        unreadable=frozenset({"local_as"}) if unreadable else frozenset(),
                        unreadable_reasons={"local_as": "field_unreadable"} if unreadable else {},
                        unreadable_text={"local_as": (
                            "the IOS summary prints nothing when the process has no neighbors in this family, "
                            "so converg cannot read the local AS from it")} if unreadable else {})


# Why a neighbor that prints no shutdown line at the process level still has no readable shutdown line.
_UNKNOWN_LINE = {
    "family_shutdown": ("neighbor {peer} holds a shutdown line inside an address family in the running "
                        "configuration; converg does not yet know how IOS applies it to the session"),
    "peer_group_shutdown": ("the peer group of neighbor {peer} holds a shutdown line in the running configuration, "
                            "which the neighbor may inherit; converg does not yet know whether it does"),
}


def configuration_family(device, value, cell=CELL, unreadable=None):
    """Every neighbor the cell's VRF configures, from the projected configuration read.

    The read lists the whole router bgp block, so a neighbor it does not print is not
    configured in the VRF. A VRF the block does not print has no BGP configuration: the
    family is empty and has no process record, which is what absence looks like.
    """
    if not isinstance(value, Mapping) or not isinstance(value.get("vrfs"), Mapping):
        raise TypeError("the normalized configuration has no vrfs mapping")
    whole = _whole_part(unreadable, CONFIG_READ)
    if whole is not None:
        return c.FamilyFacts((), replace(process_fact(device, {}, cell), unreadable=frozenset({"*"}),
                                         unreadable_reasons={"*": whole.reason}), enumerated=False)
    scope = value["vrfs"].get(cell.to_dict().get("vrf"))
    if scope is None:
        return c.FamilyFacts(())
    records = []
    for peer, neighbor in scope["neighbors"].items():
        if not CATEGORY.key_domain(peer) or not isinstance(neighbor, Mapping):
            raise ValueError("invalid normalized configured neighbor key or record")
        remote = neighbor.get("remote_as")
        line = "graceful" if neighbor.get("shutdown_graceful") is True else "plain" if neighbor.get("shutdown") else "none"
        # A peer group's shutdown line may reach the member. Whether IOS applies it, and whether a
        # member's own clear overrides it, is not measured, so a member with no line of its own has
        # no readable shutdown line. Its own line is evidence by itself and is kept.
        # A shutdown line of its own printed inside an address family is never read as no line either.
        # How IOS applies such a line to the session is not measured.
        unknown = [] if line != "none" else [text.format(peer=peer) for flag, text in _UNKNOWN_LINE.items()
                                             if neighbor.get(flag) is True]
        records.append(c.FactRecord(c.SubjectKey(device, cell, peer), FIELDS, {
            "key": peer, "local_as": scope["local_as"], "present": True,
            **({} if unknown else {"shutdown_line": line}),
            **({"configured_through": neighbor["configured_through"]} if "configured_through" in neighbor else {}),
            **({} if remote is None else {"remote_as": remote})},
            **({"unreadable": frozenset({"shutdown_line"}),
                "unreadable_reasons": {"shutdown_line": "field_unreadable"},
                "unreadable_text": {"shutdown_line": "; ".join(unknown)}}
               if unknown else {})))
    return c.FamilyFacts(tuple(records), c.FactRecord(
        c.SubjectKey(device, cell, ""), FIELDS, {
            "key": "", "local_as": scope["local_as"], "present": True,
            "configured_vrfs": tuple(sorted(value["vrfs"]))}))


ATTRIBUTES = (
    c.Attribute("local_as", c.Kind.SCALAR, _asn, "32 bit AS", reject_conflict=True),
    c.Attribute("remote_as", c.Kind.SCALAR, _asn, "32 bit AS", reject_conflict=True),
    c.Attribute("present", c.Kind.PRESENCE, _boolean, "boolean"),
    # A graceful shutdown writes GRACEFUL_STATE (see _graceful).
    c.Attribute("enabled", c.Kind.SCALAR, lambda value: _boolean(value) or value == GRACEFUL_STATE,
                f"boolean or {GRACEFUL_STATE!r}"),
    c.Attribute("activated", c.Kind.SCALAR, _boolean, "boolean"),
    # Only ever true. It marks a neighbor converg names and never claims (see _group_member).
    # Like presence, it says the run names the subject, so it is never a reset gap.
    c.Attribute(GROUP_MEMBER, c.Kind.PRESENCE, lambda value: value is True, "true"),
    # Not in GLOBAL_RESETS: a rewrite that names the neighbor keeps it (see _graceful). Like
    # presence, it says what the run wrote for the subject, so it is never a reset gap.
    c.Attribute(GRACEFUL_MARK, c.Kind.PRESENCE, _boolean, "boolean"),
    # Only ever true, and not in GLOBAL_RESETS (see _shutdown_cleared).
    c.Attribute(CLEARED_MARK, c.Kind.PRESENCE, lambda value: value is True, "true"),
    c.Attribute("router_id", c.Kind.SCALAR,
                lambda value: value is None or (is_canonical_ip(value) and "." in value), "IPv4 address or null"),
    c.Attribute("log_neighbor_changes", c.Kind.SCALAR, _boolean, "boolean"),
    c.Attribute("default_ipv4_unicast", c.Kind.SCALAR, _boolean, "boolean"),
    # Sealed intent encodes a set as a JSON list. Accept that representation too.
    c.Attribute("vrfs", c.Kind.SET,
                lambda value: isinstance(value, (list, tuple, frozenset)) and all(
                    isinstance(name, str) and _CONFIG_VRF.fullmatch(name) for name in value), "set of VRF names"),
)


def rows_for(obligation):
    """The conjuncts of each legacy obligation group, with explicit evidence ceilings."""
    subject = obligation.subject
    expected = obligation.expected
    if obligation.kind == NEIGHBOR_UNNAMED_ABSENT:
        return _unnamed_rows(obligation)
    if obligation.kind == VRF_UNNAMED_ABSENT:
        return _unnamed_vrf_rows(obligation)
    detail = "graceful_timer" in expected
    if not set(expected) <= {"local_as", "remote_as", "graceful_timer"}:
        raise ValueError("BGP expectation has undeclared fields")
    if detail and (obligation.kind not in DETAIL_KINDS or expected["graceful_timer"] != "none"):
        raise ValueError("BGP expectation names the graceful shutdown timer outside its claim kinds")
    if any(not _asn(value) or value < 1 for name, value in expected.items() if name != "graceful_timer"):
        raise ValueError("BGP expectation has an invalid autonomous system number")
    peer = subject.key
    read_id = "bgp.summary"

    def row(field, value, *, code="STATE_MISMATCH", detail="obligation is false",
            temporal="point", witness=None, read_id=read_id):
        return c.Row(subject, field, c.Equals(value), c.Polarity.ASSERTED, temporal,
                     c.evidence_ceiling(FIELDS, field, witness=witness), f"{read_id} / {field}",
                     code, detail, witness=witness, missing_code=code)
    from dataclasses import replace

    dimensions = subject.cell.to_dict()
    family, vrf = _FAMILY_NAMES.get(dimensions.get("afi"), dimensions.get("afi")), dimensions.get("vrf")
    no_row = (f"neighbor {peer} has no row in the {family} summary "
              f"on {subject.device}; it is either not configured or not activated in "
              f"{family}, and this read cannot tell which.")
    remote = replace(row("remote_as", expected.get("remote_as"),
                         detail=f"neighbor {peer} reports a different remote AS"),
                     missing_detail=no_row)

    def session(state):
        """The remote AS row when the claim has one, then the state row.

        Without a remote AS the state row is alone, so it carries the missing-row text.
        """
        if "remote_as" in expected:
            return (remote, state)
        return (replace(state, missing_detail=no_row, missing_code="STATE_MISMATCH"),)
    # A configured peer that is not activated is listed only by the activation read, so its
    # remote AS is read there.
    configured = (replace(row("remote_as", expected.get("remote_as"), read_id=ACTIVATION_READ,
                              detail=f"neighbor {peer} reports a different remote AS"),
                          missing_detail=f"neighbor {peer} is not configured in VRF {vrf}"),
                  ) if "remote_as" in expected else ()
    # The neighbor detail rows, when the claim joins that read. Each is checked at every read the claim
    # is judged on, also inside an age interval. A timer row of `none` alone could join a detail taken
    # after the session changed, so the detail's own session state must agree with the claim too.
    timer = (replace(row("graceful_timer", "none", read_id=NEIGHBOR_DETAIL_READ,
                         detail=f"neighbor {peer} has a graceful shutdown timer running on {subject.device}, "
                                "and the session will reset when the timer ends"),
                     missing_detail=no_row if obligation.kind == SESSION_ESTABLISHED else
                     f"neighbor {peer} is not configured in VRF {vrf}"),) if detail else ()
    detail_state = {
        # A session the detail shows down did not stay Established, as the state row says; when both
        # fail, the state row's text is the one shown.
        SESSION_ESTABLISHED: (replace(
            row("detail_state", "Established", read_id=NEIGHBOR_DETAIL_READ, code="CONVERGENCE_TIMEOUT",
                detail=f"the neighbor detail of {peer} on {subject.device} does not show the session Established; "
                       "the session changed between the reads of one round, or left Established"),
            missing_detail=no_row, missing_code="STATE_MISMATCH"),),
        NEIGHBOR_NO_SHUTDOWN_LINE: (replace(
            row("detail_state", "Established", read_id=NEIGHBOR_DETAIL_READ,
                detail=f"the neighbor detail of {peer} on {subject.device} shows the session administratively "
                       "shut down, so a shutdown is in force"),
            expected=c.OneOf(frozenset({"Established", "Idle"})),
            missing_detail=f"neighbor {peer} is not configured in VRF {vrf}"),),
    }.get(obligation.kind, ()) if detail else ()
    rules = {
        PROCESS_PRESENT: (row("local_as", expected.get("local_as"),
                              detail="the device reports a different local AS"),),
        NEIGHBOR_CONFIGURED: (remote,),
        NEIGHBOR_ACTIVATED: (
            replace(row("activated", True, read_id=ACTIVATION_READ,
                        detail=f"neighbor {peer} is not activated in {family} on {subject.device}"),
                    missing_detail=f"neighbor {peer} is not configured in VRF {vrf} or not listed by the device"),
        ),
        NEIGHBOR_NOT_ACTIVATED: (
            *configured,
            replace(row("activated", False, read_id=ACTIVATION_READ,
                        detail=f"neighbor {peer} is activated in {family} on {subject.device}"),
                    missing_detail=f"neighbor {peer} is not configured in VRF {vrf}"),
        ),
        SESSION_ESTABLISHED: session(
            row("state", "Established", code="CONVERGENCE_TIMEOUT",
                detail=f"the session to {peer} did not reach Established", temporal="stable", witness="age"),
        ),
        SESSION_ADMIN_DOWN: session(
            row("state", "Idle (Admin)", temporal="samples",
                detail=f"neighbor {peer} lacks administrative shutdown evidence; "
                "non-establishment alone cannot distinguish shutdown from connection failure"),
        ),
        NEIGHBOR_NO_SHUTDOWN_LINE: (
            replace(row("shutdown_line", "none", read_id=CONFIG_READ,
                        detail=f"neighbor {peer} holds a shutdown line in the running configuration on "
                               f"{subject.device}; a graceful one takes the session down when its timer ends"),
                    missing_detail=f"neighbor {peer} is not configured in VRF {vrf}"),
        ),
    }
    if obligation.kind == NEIGHBOR_ABSENT:
        raise ValueError("the address family summary cannot prove that a neighbor configuration is absent")
    if obligation.kind not in rules:
        raise ValueError(f"converg has no evaluation rule for obligation kind {obligation.kind!r}")
    # The detail rows come first: when two rows fail with one code, the verdict keeps the later row's
    # text, so the summary's or the configuration's own text stays the one shown.
    result = timer + detail_state + rules[obligation.kind]
    if detail and not timer:
        raise ValueError("BGP expectation names the graceful shutdown timer outside its claim kinds")
    for item in result:
        if item.field in {"local_as", "remote_as"} and not _asn(item.expected.value):
            raise ValueError(f"obligation {obligation.obligation_id} has no valid {item.field} expectation")
    return result


def _unnamed_rows(obligation):
    """Every neighbor the configuration lists in the cell, other than the named ones, is absent."""
    subject, named = obligation.subject, obligation.expected.get("named")
    fields = set(obligation.expected)
    explain = obligation.expected.get("explain_configured_through")
    if (fields not in ({"named"}, {"named", "explain_configured_through"})
            or ("explain_configured_through" in fields and explain is not True)
            or subject.key != "" or not isinstance(named, (list, tuple))
            or any(not isinstance(peer, str) or not CATEGORY.key_domain(peer) for peer in named)
            or list(named) != sorted(set(named))):
        raise ValueError("BGP unnamed-neighbor expectation must list the named neighbors in order")
    vrf = subject.cell.to_dict().get("vrf")
    scope = c.Scope(subject.device, subject.cell, (c.FieldIn("key", frozenset(named), negated=True),))
    generic = c.SetRow(scope, c.Quantifier.EACH, "present", c.Equals(False), c.Polarity.ABSENT, "point", "point",
                       f"{CONFIG_READ} / present", at_least=0,
                       detail=f"a neighbor the run does not name is still configured in VRF {vrf} on {subject.device}",
                       empty_detail="no unnamed neighbor is configured")
    if not explain:
        return (generic,)
    peer_group = replace(
        generic, scope=replace(scope, where=scope.where + (c.FieldIn("configured_through", frozenset({"peer_group"})),)),
        detail=f"a neighbor the run does not name stays configured in VRF {vrf} on {subject.device} "
               "through a peer group membership line; the global module never removes a group member as a whole",
        empty_detail="no unnamed peer group member is configured")
    activation = replace(
        generic, scope=replace(scope, where=scope.where + (c.FieldIn("configured_through", frozenset({"activation_only"})),)),
        detail=f"a neighbor the run does not name stays configured in VRF {vrf} on {subject.device} "
               "through an address family activation line only; the global module never writes address family lines",
        empty_detail="no unnamed activation-only neighbor is configured")
    return generic, peer_group, activation


def _unnamed_vrf_rows(obligation):
    subject, named = obligation.subject, obligation.expected.get("named")
    if (set(obligation.expected) != {"named"} or subject.key != "" or subject.cell != CELL
            or not isinstance(named, (list, tuple))
            or any(not isinstance(name, str) or not _CONFIG_VRF.fullmatch(name) for name in named)
            or "default" not in named or list(named) != sorted(set(named))):
        raise ValueError("BGP unnamed-VRF expectation must list the named VRFs in order, including default")
    return (c.Row(subject, "configured_vrfs", c.SubsetOf(named), c.Polarity.ASSERTED, "point", "point",
                  f"{CONFIG_READ} / vrf blocks",
                  detail=f"a VRF the run does not name still holds BGP configuration on {subject.device}",
                  missing_detail=f"no router bgp block is configured on {subject.device}"),)


def describe(cell):
    dims = dict(cell.dimensions)
    return f"transcript intent in {dims['afi']} {dims['safi']} ({dims['vrf']} vrf)"


def describe_preservation(cell, count=None):
    from ansible_collections.converg.verify.plugins.plugin_utils.evidence_text import counted

    subjects = "sessions" if count is None else counted(count, "session")
    return f"{subjects} present at read outside {describe(cell)}"


_SUMMARY = ("bgp.summary",)
KINDS = (
    c.ClaimKind(PROCESS_PRESENT, _SUMMARY),
    c.ClaimKind(NEIGHBOR_CONFIGURED, _SUMMARY),
    c.ClaimKind(NEIGHBOR_ABSENT, _SUMMARY),
    c.ClaimKind(NEIGHBOR_ACTIVATED, _SUMMARY),
    c.ClaimKind(NEIGHBOR_NOT_ACTIVATED, _SUMMARY),
    c.ClaimKind(SESSION_ESTABLISHED, _SUMMARY, temporal=True, witness="age"),
    c.ClaimKind(SESSION_ADMIN_DOWN, _SUMMARY, temporal=True,
                missing="administrative shutdown evidence is missing; "
                        "cannot distinguish shutdown from connection failure"),
    c.ClaimKind(SESSION_NOT_ESTABLISHED, _SUMMARY, temporal=True),
    # The configuration enumerates configured neighbors; the session summary lists only
    # sessions activated in its family, so it can never prove a neighbor is gone.
    c.ClaimKind(NEIGHBOR_UNNAMED_ABSENT, (CONFIG_READ,), missing="the router bgp configuration"),
    # The session summary cannot show a graceful line whose timer has not ended.
    c.ClaimKind(NEIGHBOR_NO_SHUTDOWN_LINE, (CONFIG_READ,), missing="the router bgp configuration"),
    c.ClaimKind(VRF_UNNAMED_ABSENT, (CONFIG_READ,), missing="the router bgp configuration"),
)


def conflicts(items):
    neighbors = {}
    for item in items:
        key = (item.device, item.cell.to_dict()["vrf"], item.peer)
        values = neighbors.setdefault(key, {})
        for assertion in item.assertions:
            if assertion.attribute not in {"remote_as", "enabled"}:
                continue
            if assertion.attribute in values and values[assertion.attribute] != assertion.value:
                raise engine.CompositionConflict(f"conflicting {assertion.attribute} across family cells for {item.peer}")
            values[assertion.attribute] = assertion.value


CATEGORY = c.Category(
    name="bgp", cells=("vrf", "afi", "safi"), attributes=ATTRIBUTES, fields=FIELDS, kinds=KINDS,
    omega=omega, rows=rows_for, decode=decode, describe=describe, key_domain=is_canonical_ip,
    preservation=c.PreservationSpec(c.Health("state", c.Equals("Established")),
                                    "age", describe_preservation),
    creatable=True, conflicts=conflicts, block_attributes=frozenset({"present", "local_as", "vrfs"}),
)


MAX_AS_NUMBER = (1 << 32) - 1
WITHHELD = "VALUE_SPECIFIED_IN_NO_LOG_PARAMETER"
# Both vendor modules write a neighbor entry's name as one token after `neighbor`, and the
# device reads a token that is not an address as a peer group name. converg accepts a strict
# part of that: an ASCII letter, then ASCII letters, digits, `_`, `.` and `-`. No address in
# any spelling fits, since each starts with a digit or holds a colon.
_GROUP_NAME = re.compile(r"[A-Za-z][A-Za-z0-9_.-]*")
GROUP_ENTRY = "peer_group_entry"


def is_group_name(value: Any) -> bool:
    """Whether an entry's name is a peer group name rather than a neighbor address."""
    return isinstance(value, str) and value != WITHHELD and _GROUP_NAME.fullmatch(value) is not None


def _group_entry(neighbor: Any, key: str) -> bool:
    """A group entry as extraction stores it: its name is withheld and never kept."""
    return isinstance(neighbor, dict) and neighbor.get(GROUP_ENTRY) is True and neighbor.get(key) == WITHHELD


def _entry_reasons(fields: dict[str, Any], entries: dict[str, str], others: str | None = None) -> UnclaimedReasons:
    """Name every written leaf under each entry path with its reason; `others` names the rest."""
    reasons = {}
    for path in fields.get("leaf_paths") or ():
        if not spellable_path(path):
            continue
        reason = next((entries[prefix] for prefix in entries if path.startswith(f"{prefix}.")), others)
        if reason is not None:
            reasons[path] = reason
    return UnclaimedReasons(None, reasons)


def _derived(intents):
    """The BGP obligations the composed run derives, so a label can be checked against them."""
    return omega([item for item in intents if item.category == CATEGORY.name])


def _withdrawn(task, fields, entries, claims_nothing):
    """Rows for the planner: each entry's leaves, and every other leaf when the task claims nothing."""
    others = "no_subject_in_scope" if claims_nothing else None
    found = _entry_reasons(fields, entries, others).leaf_reasons
    return [(task.sequence, path, reason) for path, reason in found.items()]


_UNSET = object()


def _recreated(task, intent):
    """Whether a later rewrite retired the subject after this task wrote it.

    Composition drops a retired subject with its sources, so a later task that writes it again
    starts a new one that this task is not a source of.
    """
    return task.sequence not in intent.sources


def _written_as(value: Any) -> int | None:
    """The AS number an entry wrote, or None when the stored value spells none."""
    try:
        return _as_int(value, "remote_as")
    except AdapterFieldError:
        return None


def _as_int(value: Any, field: str) -> int | None:
    if value is None:
        return None
    if isinstance(value, bool):
        raise AdapterFieldError(field)
    text = str(value).strip()
    try:
        if "." in text:
            parts = text.split(".")
            if len(parts) != 2 or any(not part.isdigit() for part in parts):
                raise ValueError
            high, low = (int(part) for part in parts)
            if high > 65535 or low > 65535:
                raise ValueError
            parsed = high * 65536 + low
        else:
            parsed = int(text)
        if parsed < 0 or parsed > MAX_AS_NUMBER:
            raise ValueError
        return parsed
    except (TypeError, ValueError) as error:
        raise AdapterFieldError(field) from error


GLOBAL_RESETS = frozenset({"local_as", "remote_as", "enabled"})
PROCESS_RESETS = frozenset({"router_id", "log_neighbor_changes", "default_ipv4_unicast"})


PROOF_RECIPE_VERSION = 'bgp.v1'


class _BgpProof:
    """Record the original module entry for every BGP expression."""

    proof = True
    proof_state_paths = ('state',)
    proof_entry_pattern = r'(?:process\[\d+\]|config\.(?:vrfs\[\d+\]\.|address_family\[\d+\]\.)?neighbors?\[\d+\])'

    def _capture_proof(self, fields):
        from ansible_collections.converg.verify.plugins.plugin_utils import proof

        entries = []
        if self.supports(fields):
            for location, cell, key, _neighbor in self.proof_entries(fields):
                entries.append({'entry': location, 'category': 'bgp', 'key': key, 'cell': cell.to_dict(),
                                'implicit': self._implicit_entries(fields, location, key)})
        recorded = []
        reasons = self.unclaimed_reasons(fields).leaf_reasons
        for path in fields.get('leaf_paths', ()):
            reason = self._capture_gap(path, reasons)
            if reason:
                recorded.append({'path': path, 'no_claim': reason, 'rule': self._gap_rules[reason]})
            else:
                recorded.append({'path': path, 'role': 'state' if path == 'state' else 'sources'})
        fields['proof'] = {'version': proof.CAPTURE_PROOF_VERSION, 'entries': entries, 'leaves': recorded}
        return fields

    def proof_entry_problems(self, fields):
        slots = [(point, key, cell.to_dict()) for point, cell, key, _neighbor in self.proof_entries(fields)]
        entries = fields['proof']['entries']
        if not all(isinstance(item, dict) for item in entries):
            return ['the captured BGP entry is malformed']
        actual = [(item.get('entry'), item.get('key'), item.get('cell')) for item in entries]
        if actual != slots:
            return ['the captured BGP entry does not name its written subject']
        return []

    def proof_withdrawn_rows(self, task, intents):
        return self._composition_limits(task, intents)

    def proof_support(self, contribution, expression, obligations, composed):
        """Find every device row needed by the written setting."""
        subject = SubjectKey.from_dict(expression['subject'])
        name, value = contribution['attribute'], contribution['value']
        process = SubjectKey(subject.device, subject.cell, '')
        own = [o for o in obligations if o.category == 'bgp' and o.device == subject.device]

        def matching(target, kinds, accepts):
            for item in own:
                if item.subject != target or item.kind not in kinds:
                    continue
                wanted = tuple(row for row in rows_for(item) if isinstance(row, c.Row) and accepts(row))
                if wanted and all(row in item.rows for row in wanted):
                    return [('bgp.' + name + '.' + row.field, item, row) for row in wanted]
            return []

        positive = (NEIGHBOR_CONFIGURED, NEIGHBOR_ACTIVATED, NEIGHBOR_NOT_ACTIVATED,
                    SESSION_ESTABLISHED, SESSION_ADMIN_DOWN)
        intent = composed.get(subject)
        if intent is None:
            return [], None
        if name != 'local_as' and subject.key:
            reason = unclaimed_reason(intent)
            if reason:
                return [], reason
        if name in ('enabled', GRACEFUL_MARK, CLEARED_MARK):
            reason = _shutdown_unclaimed(intent)
            if reason:
                return [], reason

        def process_claimed(cell):
            return any(item.device == subject.device and item.cell == cell and
                       unclaimed_reason(item) is None and
                       (item.peer or _replaced_by_global(item)) for item in composed.values())

        if (name == 'local_as' or name == 'present' and not subject.key) and not process_claimed(subject.cell):
            return [], 'no_subject_in_scope'
        if name == 'local_as':
            return matching(process, (PROCESS_PRESENT,), lambda r: r.field == 'local_as' and r.expected == c.Equals(value)), None
        if name == 'present' and not subject.key:
            return matching(process, (PROCESS_PRESENT,), lambda r: r.field == 'local_as'), None
        if name == 'present' and value is True:
            return matching(subject, positive, lambda r: r.field in ('remote_as', 'activated', 'state')), None
        if name == 'remote_as':
            return matching(subject, positive, lambda r: r.field == 'remote_as' and r.expected == c.Equals(value)), None
        if name == 'activated':
            kind = NEIGHBOR_ACTIVATED if value else NEIGHBOR_NOT_ACTIVATED
            return matching(subject, (kind,), lambda r: r.field == 'activated' and r.expected == c.Equals(value)), None
        if name == 'vrfs':
            if contribution['component'] == {'exact': True}:
                # A family in another VRF widens the permitted set in the configuration read.
                configured = set(intent.get('vrfs') or ())
                configured.update(item.cell.to_dict()['vrf'] for item in composed.values()
                                  if item.device == subject.device)
                if configured != set(value):
                    return [], 'no_reader_for_leaf'
                return matching(process, (VRF_UNNAMED_ABSENT,), lambda r: r.field == 'configured_vrfs' and
                                set(value) == set(r.expected.items)), None
            target = SubjectKey(subject.device, c.Cell.from_dict({**subject.cell.to_dict(), 'vrf': value}), '')
            if not process_claimed(target.cell):
                return [], 'no_subject_in_scope'
            return matching(target, (PROCESS_PRESENT,), lambda r: r.field == 'local_as'), None
        if name == GROUP_MEMBER:
            return [], GROUP_MEMBER
        if name in ('enabled', GRACEFUL_MARK, CLEARED_MARK):
            if value == GRACEFUL_STATE or name == GRACEFUL_MARK and value is True:
                return [], GRACEFUL
            enabled = value if name == 'enabled' else name == CLEARED_MARK
            kind = SESSION_ESTABLISHED if enabled else SESSION_ADMIN_DOWN
            detailed = (self.platform == IOS_PLATFORM and enabled and
                        (name == CLEARED_MARK or name == 'enabled' and contribution['polarity'] == 'asserted'))
            fields = {'state', 'graceful_timer', 'detail_state'} if detailed else {'state'}
            rows = matching(subject, (kind,), lambda r: r.field in fields)
            if detailed:
                guards = matching(subject, (NEIGHBOR_NO_SHUTDOWN_LINE,), lambda r: r.field in
                                  ('shutdown_line', 'graceful_timer', 'detail_state'))
                if {row.field for _recipe, _item, row in rows} != fields or len(guards) != 3:
                    return [], None
                rows.extend(guards)
            return rows, None
        return [], None

    _gap_rules = MappingProxyType({'no_admission_for_leaf': 'bgp_unadmitted_option', GROUP_ENTRY: 'bgp_group_entry',
                                   GROUP_MEMBER: 'bgp_group_member'})

    def _capture_gap(self, path, reasons):
        reason = reasons.get(path)
        if reason:
            return reason
        if re.sub(r'\[\d+\]', '[]', path) not in self.claimed_fields:
            return 'no_admission_for_leaf'
        return None

    def proof_no_claim_holds(self, rule, path, context=None):
        return bool(context and context.fields is not None and rule in self._gap_rules.values()
                    and self._gap_rules.get(self._capture_gap(path, self.unclaimed_reasons(context.fields).leaf_reasons)) == rule)

    def proof_source_role(self, path):
        return 'sources' if path != 'state' and re.sub(r'\[\d+\]', '[]', path) in self.claimed_fields else None

    @staticmethod
    def _implicit_entries(fields, location, key):
        if not key:
            items = [('present', None), ('vrfs', {'member': 'default'})]
            if fields.get('state') == 'replaced':
                items.append(('vrfs', {'exact': True}))
        else:
            items = [(name, None) for name in ('present', GROUP_MEMBER, GRACEFUL_MARK, CLEARED_MARK, 'enabled')]
        return [{'attribute': name, 'component': component, 'rule': 'bgp_derived_input'}
                for name, component in items]

    def proof_implicit_from_fields(self, rule, record, expression, fields):
        if rule != 'bgp_derived_input' or expression['category'] != 'bgp' or not isinstance(fields, dict):
            return False
        subject = SubjectKey.from_dict(expression['subject'])
        for location, cell, key, neighbor in self.proof_entries(fields):
            if (location, cell, key) == (expression['entry'], subject.cell, subject.key):
                break
        else:
            return False
        name, value, component = record['attribute'], record['value'], record['component']
        if name == 'vrfs':
            if key or cell != CELL or getattr(self, 'vrf_list_key', None) is None:
                return False
            if component == {'member': 'default'}:
                return value == 'default'
            return (component == {'exact': True} and fields.get('state') == 'replaced'
                    and value == sorted({'default', *fields.get('vrfs', ())}))
        if component is not None or not isinstance(self, BgpGlobalAdapter):
            return False
        if name == 'present':
            return value is True
        if not key:
            return False
        if name == GROUP_MEMBER:
            return value is True and neighbor.get(GROUP_MEMBER) is True
        if name == 'enabled':
            return value == GRACEFUL_STATE and neighbor.get(GRACEFUL_MARK) is True
        if name == GRACEFUL_MARK and value is True:
            return neighbor.get(GRACEFUL_MARK) is True
        shutdown = neighbor.get('shutdown')
        if not self.shutdown_is_dict or not isinstance(shutdown, dict):
            return False
        if name == CLEARED_MARK:
            return value is True and shutdown.get('set') is False
        if name == GRACEFUL_MARK and value is False:
            return all(isinstance(entry.get('shutdown'), dict) and entry['shutdown'].get('set') is True
                       for entry in fields['neighbors'])
        return False


class BgpGlobalAdapter(_BgpProof):
    """Adapter for one vendor's BGP global resource module.

    Under replaced the module rewrites the router bgp block: it removes every neighbor the
    task does not name and strips a named neighbor's leaves the task leaves out, which
    resets its shutdown. For a named neighbor without a remote AS it sends
    `no neighbor X remote-as` with the AS the device held, so what the device keeps depends
    on its earlier configuration. It never touches the address family activation
    statements, so activation is not reset (measured on both vendor modules with each
    module's own unit-test harness).
    """

    states = frozenset({"merged", "replaced"})
    resets = GLOBAL_RESETS
    state_reasons = MappingProxyType({
        "deleted": "The module keeps the router bgp process and removes neighbors in a way that differs by "
                   "platform and by what the task names; converg does not claim it yet.",
        "overridden": "Override removes every unnamed neighbor in every VRF and family; proving that "
                      "needs the configuration read in every cell.",
    })

    def __init__(
        self,
        action: str,
        neighbor_key: str,
        shutdown_is_dict: bool,
        argspec_module: str,
        argspec_class: str,
        block: tuple[str, ...],
        process_resets: frozenset[str],
        vrf_list_key: str | None = None,
        retirement_vrf_absence: bool = False,
    ) -> None:
        self.action = action
        self.platform = packs.for_action(action).platform
        self.category = CATEGORY
        self.neighbor_key = neighbor_key
        self.shutdown_is_dict = shutdown_is_dict
        self.argspec_module = argspec_module
        self.argspec_class = argspec_class
        self.block = block
        self.process_resets = process_resets
        self.vrf_list_key = vrf_list_key
        self.retirement_vrf_absence = retirement_vrf_absence

    @property
    def claimed_fields(self) -> tuple[str, ...]:
        prefix = f"config.{self.neighbor_key}[]"
        shutdown = f"{prefix}.shutdown.set" if self.shutdown_is_dict else f"{prefix}.shutdown"
        vrf_fields = (() if self.vrf_list_key is None else (
            f"config.{self.vrf_list_key}[].vrf",
            f"config.{self.vrf_list_key}[].{self.neighbor_key}[].neighbor_address",
            f"config.{self.vrf_list_key}[].{self.neighbor_key}[].remote_as",
            f"config.{self.vrf_list_key}[].{self.neighbor_key}[].shutdown"))
        return vrf_fields + (
            "config.as_number",
            f"{prefix}.neighbor_address",
            f"{prefix}.remote_as",
            shutdown,
            "state",
        )

    def extract(self, args: dict[str, Any], written: set[str] | None = None) -> dict[str, Any]:
        """Project claimed values and retain written leaves as value-free paths."""
        config = args.get("config")
        if not isinstance(config, dict):
            config = {}
        raw_neighbors = config.get(self.neighbor_key)
        if not isinstance(raw_neighbors, list):
            raw_neighbors = []

        neighbors: list[dict[str, Any]] = []
        for raw_neighbor in raw_neighbors:
            if not isinstance(raw_neighbor, dict):
                neighbors.append({})
                continue
            neighbor: dict[str, Any] = {}
            for key in ("neighbor_address", "remote_as"):
                if raw_neighbor.get(key) is not None:
                    neighbor[key] = raw_neighbor[key]
            if is_group_name(neighbor.get("neighbor_address")):
                # A group entry. A group name is not an admitted value, so it is never kept.
                neighbor.update(neighbor_address=WITHHELD, **{GROUP_ENTRY: True})
            elif (is_canonical_ip(neighbor.get("neighbor_address")) and "remote_as" not in neighbor
                  and raw_neighbor.get("peer_group")):
                # The group's name is never kept; only that the neighbor takes its remote AS from it.
                neighbor[GROUP_MEMBER] = True

            shutdown = raw_neighbor.get("shutdown")
            if self.shutdown_is_dict:
                if isinstance(shutdown, dict) and shutdown.get("set") is not None:
                    neighbor["shutdown"] = {"set": shutdown["set"]}
                if isinstance(shutdown, dict) and shutdown.get("graceful") is not None and shutdown.get("set") is not False:
                    # The module sends a graceful shutdown, also when `set` is left out. Only that is kept.
                    neighbor[GRACEFUL_MARK] = True
            elif shutdown is not None:
                neighbor["shutdown"] = shutdown
            neighbors.append(neighbor)

        invalid_vrfs, vrfs, vrf_entries = [], set(), []
        if self.vrf_list_key is not None:
            for index, vrf in enumerate(config.get(self.vrf_list_key) or []):
                prefix = f"config.{self.vrf_list_key}[{index}]"
                if not isinstance(vrf, dict) or not isinstance(vrf.get("vrf"), str) or not vrf["vrf"]:
                    invalid_vrfs.append(f"{prefix}.vrf")
                    continue
                if _CONFIG_VRF.fullmatch(vrf["vrf"]):
                    vrfs.add(vrf["vrf"])
                    # Each entry keeps its written path, so its name leaf is judged by its own name.
                    vrf_entries.append({"path": prefix, "vrf": vrf["vrf"]})
                nested = self.extract({"config": {self.neighbor_key: vrf.get(self.neighbor_key)},
                                       "state": args.get("state")})
                for number, neighbor in enumerate(nested["neighbors"]):
                    neighbors.append({**neighbor, "vrf": vrf["vrf"],
                                      "path": f"{prefix}.{self.neighbor_key}[{number}]"})

        ignored = _argspec_alias_paths(self.argspec_module, self.argspec_class)
        shape, leaf_paths = coverage_paths(args, ignored, written)
        return self._capture_proof({
            "as_number": config.get("as_number"),
            "state": args.get("state"),
            "neighbors": neighbors,
            "shape": shape,
            "leaf_paths": leaf_paths,
            **({"invalid_vrfs": invalid_vrfs} if invalid_vrfs else {}),
            **({"vrfs": sorted(vrfs), "vrf_entries": vrf_entries} if self.vrf_list_key in config else {}),
        })

    def supports(self, fields: dict[str, Any]) -> bool:
        shape = fields.get("shape")
        if not isinstance(shape, (list, tuple, set, frozenset)):
            return False
        return (
            fields.get("state") in self.states
            and not self.invalid_fields(fields)
        )

    def invalid_fields(self, fields: dict[str, Any]) -> tuple[str, ...]:
        """Name fields whose present values cannot become intent."""
        invalid: list[str] = list(fields.get("alias_conflicts", ())) + list(fields.get("invalid_vrfs", ()))
        try:
            _as_int(fields.get("as_number"), "config.as_number")
        except AdapterFieldError as error:
            invalid.append(error.field)

        neighbors = fields.get("neighbors")
        if not isinstance(neighbors, (list, tuple)):
            return ("config.neighbors",)
        if "vrf_entries" in fields and not self._vrf_entries_valid(fields):
            invalid.append(f"config.{self.vrf_list_key or 'vrfs'}")
        for index, neighbor in enumerate(neighbors):
            prefix = neighbor.get("path", f"config.{self.neighbor_key}[{index}]") if isinstance(neighbor, dict) else f"config.{self.neighbor_key}[{index}]"
            if not isinstance(neighbor, dict):
                invalid.append(prefix)
                continue
            if "shutdown" in neighbor:
                shutdown = neighbor["shutdown"]
                if self.shutdown_is_dict:
                    shutdown = shutdown.get("set") if isinstance(shutdown, dict) else None
                if type(shutdown) is not bool:
                    invalid.append(f"{prefix}.shutdown")
            peer = neighbor.get("neighbor_address")
            if not is_canonical_ip(peer) and not _group_entry(neighbor, "neighbor_address"):
                invalid.append(f"{prefix}.neighbor_address")
            if GROUP_MEMBER in neighbor and (neighbor[GROUP_MEMBER] is not True or "remote_as" in neighbor
                                             or not is_canonical_ip(peer)):
                invalid.append(f"{prefix}.peer_group")
            if GRACEFUL_MARK in neighbor and (neighbor[GRACEFUL_MARK] is not True or not self.shutdown_is_dict):
                invalid.append(f"{prefix}.shutdown.graceful")
            try:
                _as_int(neighbor.get("remote_as"), f"{prefix}.remote_as")
            except AdapterFieldError as error:
                invalid.append(error.field)
        return tuple(invalid)

    def _vrf_entries_valid(self, fields):
        """Whether the stored VRF entries are as extraction writes them.

        Each has a distinct list path and an admitted name from the stored names, and each path is
        one whose name leaf the task wrote, so no slot stands in for a written entry. Each neighbor
        stored with a VRF sits under exactly one mapped entry path, and that entry names the same VRF.
        """
        entries, names = fields["vrf_entries"], fields.get("vrfs")
        if (self.vrf_list_key is None or not isinstance(entries, (list, tuple))
                or not isinstance(names, (list, tuple))):
            return False
        pattern = re.compile(rf"config\.{re.escape(self.vrf_list_key)}\[(0|[1-9][0-9]*)\]")
        if not all(isinstance(entry, dict) and set(entry) == {"path", "vrf"} and isinstance(entry["path"], str)
                   and pattern.fullmatch(entry["path"]) and isinstance(entry["vrf"], str)
                   and _CONFIG_VRF.fullmatch(entry["vrf"]) and entry["vrf"] in names for entry in entries):
            return False
        mapping = {entry["path"]: entry["vrf"] for entry in entries}
        if len(mapping) != len(entries) or set(mapping.values()) != set(names):
            return False
        written = {path[:-len(".vrf")] for path in fields.get("leaf_paths") or ()
                   if isinstance(path, str) and path.endswith(".vrf") and pattern.fullmatch(path[:-len(".vrf")])}
        if not set(mapping) <= written:
            return False
        nested = re.compile(rf"({pattern.pattern})\.{re.escape(self.neighbor_key)}\[(0|[1-9][0-9]*)\]")
        for neighbor in fields.get("neighbors") or ():
            if isinstance(neighbor, dict) and "vrf" in neighbor:
                match = nested.fullmatch(neighbor["path"]) if isinstance(neighbor.get("path"), str) else None
                if match is None or mapping.get(match.group(1)) != neighbor["vrf"] and (
                        match.group(1) in mapping or _admitted_vrf(neighbor["vrf"])):
                    # An entry whose name is not admitted has no mapping, as extraction writes it.
                    return False
        return True

    def withhold_invalid(self, fields: dict[str, Any]) -> dict[str, Any]:
        """Replace claimed values that cannot become intent with the no_log marker.

        Classification names the same invalid fields afterwards, so the task fails
        the same way without its unusable values being stored.
        """
        invalid = set(self.invalid_fields(fields))
        if not invalid:
            return fields
        withheld = dict(fields)
        if "config.as_number" in invalid:
            withheld["as_number"] = WITHHELD
        neighbors = []
        for index, neighbor in enumerate(fields.get("neighbors") or ()):
            if isinstance(neighbor, dict):
                prefix = neighbor.get("path", f"config.{self.neighbor_key}[{index}]") if isinstance(neighbor, dict) else f"config.{self.neighbor_key}[{index}]"
                neighbor = {
                    key: WITHHELD if f"{prefix}.{key}" in invalid else value
                    for key, value in neighbor.items()
                }
            neighbors.append(neighbor)
        withheld["neighbors"] = neighbors
        return withheld

    @staticmethod
    def _claimable(neighbor):
        """A neighbor entry that is neither a group entry nor a member without a remote AS."""
        return not _group_entry(neighbor, "neighbor_address") and not (
            isinstance(neighbor, dict) and neighbor.get(GROUP_MEMBER) is True)

    def unclaimed_reasons(self, fields: dict[str, Any]) -> UnclaimedReasons:
        """Name the leaves of each group entry and each member without a remote AS."""
        neighbors = fields.get("neighbors")
        if fields.get("state") not in self.states or not isinstance(neighbors, (list, tuple)):
            return UnclaimedReasons(None, {})
        entries = {}
        for index, neighbor in enumerate(neighbors):
            if self._claimable(neighbor):
                continue
            path = neighbor.get("path", f"config.{self.neighbor_key}[{index}]")
            entries[path] = GROUP_ENTRY if _group_entry(neighbor, "neighbor_address") else GROUP_MEMBER
        return _entry_reasons(fields, entries)

    def withdrawn_rows(self, task, intents):
        return self._composition_limits(task, intents)

    def _composition_limits(self, task, intents):
        """The rows of this task whose neighbor the composed run claims nothing about.

        Each row is (sequence, path, reason). When no entry of a task without a process cell
        keeps a claim, its other leaves have no subject in scope.
        """
        fields, lost, entries, claims = task.to_dict()["fields"], _lost(intents), {}, False
        composed = {item.subject: item for item in intents if item.category == CATEGORY.name}
        shutdown = []
        for index, neighbor in enumerate(fields.get("neighbors") or ()):
            if not isinstance(neighbor, dict) or not is_canonical_ip(neighbor.get("neighbor_address")):
                continue
            subject = SubjectKey(task.host, self.neighbor_cell(neighbor), neighbor["neighbor_address"])
            path = neighbor.get("path", f"config.{self.neighbor_key}[{index}]")
            # Retirement comes first, for a graceful entry too: the rewrite removed what it wrote.
            if subject not in composed:
                # A later rewrite retired the neighbor. Its absence claim never proves this entry.
                entries[path] = SUPERSEDED
                continue
            if _recreated(task, composed[subject]):
                # A later rewrite retired the neighbor and a later task wrote it again. The claims,
                # or the reason none is made, come from that task alone, even when it wrote the same
                # values.
                entries[path] = SUPERSEDED
                continue
            cleared = neighbor.get(GRACEFUL_MARK) is True and not _graceful(composed[subject])
            if neighbor.get(GRACEFUL_MARK) is True and not cleared:
                entries[path] = GRACEFUL
                continue
            if subject in lost:
                entries[path] = lost[subject]
                if lost[subject] == NO_REMOTE_AS and "remote_as" in neighbor:
                    # This entry named the remote AS, and a later replaced task reset it.
                    entries[path] = self._superseded(fields, index, "remote_as")
                elif lost[subject] == NO_REMOTE_AS and fields.get("state") == "replaced" and (
                        min(composed[subject].sources) < task.sequence or any(
                            isinstance(earlier, dict) and "remote_as" in earlier
                            and self._identity(earlier) == self._identity(neighbor)
                            for earlier in fields["neighbors"][:index])):
                    # This replaced entry names the neighbor without a remote AS, so the module resets
                    # the remote AS the device held. An earlier task wrote the neighbor and may have
                    # named one, or an earlier entry of this task named one, so `remote_as_not_named`
                    # may not be true of this entry.
                    entries[path] = REPLACED_NO_REMOTE_AS
                if lost[subject] == GRACEFUL and "shutdown" in neighbor and composed[subject].enabled is not (
                        not (neighbor["shutdown"]["set"] if self.shutdown_is_dict else neighbor["shutdown"])):
                    # Its own shutdown setting was the entry's only claim; a later graceful one replaced it.
                    entries[path] = self._superseded(fields, index, "enabled")
                continue
            claims = True
            # A neighbor kept by another claim, such as its activation, may still get no session
            # claim. Its shutdown leaf then has nothing behind it.
            withheld = _shutdown_unclaimed(composed[subject]) if subject in composed else None
            if "remote_as" in neighbor and composed[subject].remote_as != _written_as(neighbor["remote_as"]):
                # A later replaced task that names the neighbor without a remote AS reset it.
                shutdown.append((task.sequence, f"{path}.remote_as", self._superseded(fields, index, "remote_as")))
            if "shutdown" in neighbor:
                leaf = f"{path}.shutdown.set" if self.shutdown_is_dict else f"{path}.shutdown"
                value = neighbor["shutdown"]["set"] if self.shutdown_is_dict else neighbor["shutdown"]
                if cleared:
                    # A later plain shutdown replaced this graceful one; the claim is about that one.
                    shutdown.append((task.sequence, leaf, self._superseded(fields, index, "enabled")))
                elif composed[subject].enabled is not (not value):
                    # A later task wrote the other value or reset it; the claim is about the final value.
                    shutdown.append((task.sequence, leaf, self._superseded(fields, index, "enabled")))
                elif withheld is not None:
                    shutdown.append((task.sequence, leaf, withheld))
        derived = _derived(intents)
        process = any(item.kind == PROCESS_PRESENT and item.device == task.host and item.cell in self._carrier_cells(fields)
                      for item in derived)
        return _withdrawn(task, fields, entries, not claims and not process) + shutdown + self._vrf_rows(
            task, fields, derived)

    def _identity(self, neighbor):
        return self.neighbor_cell(neighbor), neighbor.get("neighbor_address")

    def _written(self, neighbor, name):
        """What one entry writes for `remote_as` or `enabled`, as to_assertions builds it, or _UNSET."""
        if name == "remote_as":
            return _written_as(neighbor["remote_as"]) if "remote_as" in neighbor else _UNSET
        if neighbor.get(GRACEFUL_MARK) is True:
            return GRACEFUL_STATE
        if "shutdown" in neighbor:
            return not (neighbor["shutdown"]["set"] if self.shutdown_is_dict else neighbor["shutdown"])
        return _UNSET

    def _superseded(self, fields, index, name):
        """Why the value entry `index` wrote for `name` is not the final one.

        A later entry of the same task for the same neighbor writes over it, as composition does,
        and under replaced such an entry that leaves the value out resets it. A member entry writes
        and resets nothing. When the task's own entries leave the value this entry wrote, a later
        task replaced it.
        """
        neighbors = fields["neighbors"]
        mine = self._written(neighbors[index], name)
        final, same = mine, self._identity(neighbors[index])
        for later in neighbors[index + 1:]:
            if not isinstance(later, dict) or not self._claimable(later) or self._identity(later) != same:
                continue
            value = self._written(later, name)
            final = value if value is not _UNSET else None if fields.get("state") == "replaced" else final
        return LATER_ENTRY if final != mine else SUPERSEDED

    def _carrier_cells(self, fields):
        """The cells this task's process carriers address, as to_assertions builds them."""
        replaced = fields.get("state") == "replaced"
        carries_vrfs = self.vrf_list_key is not None and bool(fields.get("vrfs"))
        cells = [CELL] if replaced or carries_vrfs else []
        if self.vrf_list_key is not None:
            names = (fields.get("vrfs", ()) if replaced else {
                neighbor.get("vrf", "default") for neighbor in fields.get("neighbors") or ()
                if isinstance(neighbor, dict) and self._claimable(neighbor)})
            cells.extend(self.neighbor_cell({"vrf": name}) for name in sorted(set(names) - {"default"}))
        return cells

    def _asserted_cells(self, fields):
        """The cells this task's process carriers address, as to_assertions builds them."""
        replaced = fields.get("state") == "replaced"
        cells = [CELL] if replaced or (self.vrf_list_key is not None and fields.get("vrfs")) else []
        if replaced and self.vrf_list_key is not None:
            cells.extend(self.neighbor_cell({"vrf": vrf}) for vrf in fields.get("vrfs", ()) if vrf != "default")
        if not replaced and self.vrf_list_key is not None:
            cells.extend(self.neighbor_cell({"vrf": vrf}) for vrf in sorted({
                neighbor.get("vrf", "default") for neighbor in fields["neighbors"] if self._claimable(neighbor)
            } - {"default"}))
        return cells

    def _vrf_rows(self, task, fields, derived):
        """Each VRF entry's name leaf when no obligation of the run is in that VRF's cell.

        Each entry's name is the one extraction stored with its written path. An entry without a
        stored name is never verified: its name is not inferred from the other entries.
        """
        if self.vrf_list_key is None:
            return []
        names = {entry["path"]: entry["vrf"] for entry in fields.get("vrf_entries") or ()
                 if isinstance(entry, dict) and "path" in entry and "vrf" in entry}
        claimed = {item.cell for item in derived if item.device == task.host}
        rows = []
        for path in fields.get("leaf_paths") or ():
            match = re.fullmatch(rf"(config\.{self.vrf_list_key}\[\d+\])\.vrf", str(path))
            if match is None:
                continue
            name = names.get(match.group(1))
            if name is None or self.neighbor_cell({"vrf": name}) not in claimed:
                rows.append((task.sequence, path, "no_subject_in_scope"))
        return rows

    @staticmethod
    def neighbor_cell(neighbor):
        return c.Cell.from_dict({**CELL.to_dict(), "vrf": neighbor.get("vrf", "default")})

    def proof_entry_problems(self, fields):
        problems = super().proof_entry_problems(fields)
        positions = {}
        for neighbor in fields['neighbors']:
            path = neighbor.get('path')
            if 'vrf' not in neighbor:
                if path is not None:
                    problems.append('a global neighbor has a nested source path')
                continue
            if not isinstance(path, str):
                problems.append('a VRF neighbor lacks its source path')
                continue
            parent = path.rsplit('.', 1)[0]
            ordinal = positions.get(parent, 0)
            if path != f'{parent}.{self.neighbor_key}[{ordinal}]':
                problems.append('a VRF neighbor has another source position')
            positions[parent] = ordinal + 1
        return problems

    def proof_entries(self, fields):
        for index, cell in enumerate(self._asserted_cells(fields)):
            yield f'process[{index}]', cell, '', {}
        for index, neighbor in enumerate(fields['neighbors']):
            if not _group_entry(neighbor, 'neighbor_address'):
                location = neighbor.get('path', f'config.{self.neighbor_key}[{index}]')
                yield location, self.neighbor_cell(neighbor), neighbor['neighbor_address'], neighbor

    def proof_source_links(self, path, fields):
        links = []
        for location, cell, key, neighbor in self.proof_entries(fields):
            attr = None
            if path == 'config.as_number' and fields.get('as_number') is not None and not neighbor.get(GROUP_MEMBER):
                attr = 'local_as'
            elif key and path.startswith(location + '.'):
                attr = {'neighbor_address': 'present', 'remote_as': 'remote_as',
                        'shutdown.set' if self.shutdown_is_dict else 'shutdown': 'enabled'}.get(path[len(location) + 1:])
            elif path.endswith('.vrf') and not key:
                name = next((entry['vrf'] for entry in fields.get('vrf_entries', ()) if entry['path'] + '.vrf' == path), None)
                if name == cell.to_dict()['vrf']:
                    attr = 'present'
                if name and cell == CELL:
                    links.append((location, 'vrfs', {'member': name}))
            if attr is not None:
                links.append((location, attr, None))
        return links

    def subject_keys(self, device, fields):
        """Name transcript subjects even when a different leaf makes the task unsupported."""
        return tuple(SubjectKey(device, self.neighbor_cell(neighbor), neighbor["neighbor_address"])
                     for neighbor in fields.get("neighbors", ())
                     if isinstance(neighbor, dict)
                     and is_canonical_ip(neighbor.get("neighbor_address")))

    def to_assertions(self, device, fields, binding):
        invalid = self.invalid_fields(fields)
        if invalid:
            raise AdapterFieldError(invalid[0])
        if not self.supports(fields):
            raise AdapterFieldError("shape or state")
        local_as = _as_int(fields.get("as_number"), "config.as_number")
        produced = []
        replaced = fields["state"] == "replaced"
        # The IOS module can drop a plain `neighbor X shutdown` when another neighbor entry of the
        # same task does not write `shutdown.set: true` (measured on the IOS collection 11.4.2; 11.7.0
        # sends it). Group entries, members and graceful entries without `set` count as not shut. Only
        # the adapter whose binding declares a shutdown dictionary uses this rule.
        plain_shutdown_sent = all(
            isinstance(other, dict) and isinstance(other.get("shutdown"), dict) and other["shutdown"].get("set") is True
            for other in fields["neighbors"])
        for cell in self._asserted_cells(fields):
            values = {"present": True, **({"local_as": local_as} if local_as is not None else {})}
            if self.vrf_list_key is not None and cell == CELL:
                values["vrfs"] = frozenset({"default", *fields.get("vrfs", ())})
            # These process leaves belong to the default block. Name each gap once.
            resets = (self.process_resets if cell == CELL else frozenset()) if replaced else None
            produced.append(engine.assert_named(
                self.category, binding, SubjectKey(device, cell, ""), values, fields["state"],
                resets=resets, block=self.block if replaced else None))
        for index, neighbor in enumerate(fields["neighbors"]):
            if _group_entry(neighbor, "neighbor_address"):
                continue  # A group entry names no neighbor, and converg does not verify peer groups.
            if neighbor.get(GRACEFUL_MARK) is True:
                # Named, so a rewrite keeps it and the unnamed-neighbor claim excludes it. Its
                # shutdown setting replaces an earlier one, so no session claim is made, and under
                # replaced it resets what it leaves out, as the module does. A remote AS it writes
                # composes like any other: an equal earlier one stands, a different one conflicts.
                # Its own leaves still claim nothing.
                subject = SubjectKey(device, self.neighbor_cell(neighbor), neighbor["neighbor_address"])
                remote_as = _as_int(neighbor.get("remote_as"), f"config.{self.neighbor_key}[{index}].remote_as")
                values = {"present": True, "enabled": GRACEFUL_STATE, GRACEFUL_MARK: True,
                          **({"local_as": local_as} if local_as is not None else {}),
                          **({"remote_as": remote_as} if remote_as is not None else {})}
                produced.append(engine.assert_named(
                    self.category, binding, subject, values, fields["state"],
                    resets=self.resets, block=None if not replaced else self.block))
                continue
            if neighbor.get(GROUP_MEMBER) is True:
                # Named, so a rewrite keeps it and the unnamed-neighbor claim excludes it. It resets
                # nothing: converg claims nothing about it, not even a reset.
                subject = SubjectKey(device, self.neighbor_cell(neighbor), neighbor["neighbor_address"])
                produced.append(engine.assert_named(
                    self.category, binding, subject, {"present": True, GROUP_MEMBER: True}, fields["state"],
                    resets=frozenset(), block=self.block if replaced else None))
                continue
            values = {"present": True}
            if local_as is not None:
                values["local_as"] = local_as
            remote_as = _as_int(neighbor.get("remote_as"),
                                f"config.{self.neighbor_key}[{index}].remote_as")
            if remote_as is not None:
                values["remote_as"] = remote_as
            if "shutdown" in neighbor:
                shutdown = neighbor["shutdown"]
                values["enabled"] = not (shutdown["set"] if self.shutdown_is_dict else shutdown)
                if self.shutdown_is_dict and shutdown["set"] is True and plain_shutdown_sent:
                    # A plain `neighbor X shutdown` replaces a graceful line.
                    values[GRACEFUL_MARK] = False
                if self.shutdown_is_dict and shutdown["set"] is False:
                    values[CLEARED_MARK] = True
            produced.append(
                engine.assert_named(
                    self.category, binding,
                    SubjectKey(device, self.neighbor_cell(neighbor), neighbor["neighbor_address"]),
                    values, fields["state"], resets=self.resets,
                    block=self.block if fields["state"] == "replaced" else None,
                )
            )
        return produced

    def to_intent(self, device, fields, binding):
        return self.to_assertions(device, fields, binding)


class BgpAddressFamilyAdapter(_BgpProof):
    """Adapter for one vendor's BGP address family resource module.

    A neighbor entry names a peer in one family cell. The adapter claims the peer's
    activation in that cell and the device's AS; everything else the entry writes is
    unclaimed coverage.
    """

    states = frozenset({"merged", "replaced"})
    # replaced rewrites the family's activation statements and nothing of the neighbor
    # itself, so it resets activation only; remote AS and shutdown keep earlier claims.
    resets = frozenset({"activated"})
    state_reasons = MappingProxyType({
        "deleted": "Deleting an address family returns its neighbors to the VRF's default activation; "
                   "proving that needs the configuration read, which lands with the BGP deletion pass.",
        "overridden": "Override removes every unnamed address family and activation in every VRF; "
                      "proving that needs the configuration read in every cell.",
    })
    _CARRIED = MappingProxyType({"activate": "activated"})

    def __init__(self, action, neighbor_key, identity_keys, safi_default, safi_in_key, carries,
                 argspec_module, argspec_class):
        if set(carries) - set(self._CARRIED) or len(identity_keys) != 1:
            raise ValueError("this adapter carries activate under one identity key only")
        self.action = action
        self.platform = packs.for_action(action).platform
        self.category = CATEGORY
        self.neighbor_key = neighbor_key
        self.identity_key = identity_keys[0]
        self.safi_default = safi_default
        self.safi_in_key = safi_in_key
        self.carries = tuple(carries)
        self.argspec_module = argspec_module
        self.argspec_class = argspec_class

    @property
    def claimed_fields(self) -> tuple[str, ...]:
        family = "config.address_family[]"
        neighbor = f"{family}.{self.neighbor_key}[]"
        return ("config.as_number", f"{family}.afi", f"{family}.safi", f"{family}.vrf",
                f"{neighbor}.{self.identity_key}",
                *(f"{neighbor}.{leaf}" for leaf in self.carries), "state")

    def extract(self, args: dict[str, Any], written: set[str] | None = None) -> dict[str, Any]:
        """Project each family entry's cell and each neighbor's identity and carried leaves."""
        config = args.get("config")
        if not isinstance(config, dict):
            config = {}
        raw_families = config.get("address_family")
        families = []
        for index, entry in enumerate(raw_families if isinstance(raw_families, list) else []):
            path = f"config.address_family[{index}]"
            if not isinstance(entry, dict):
                families.append({"path": path})
                continue
            neighbors = []
            raw_neighbors = entry.get(self.neighbor_key)
            for number, raw in enumerate(raw_neighbors if isinstance(raw_neighbors, list) else []):
                neighbor = {"path": f"{path}.{self.neighbor_key}[{number}]"}
                if isinstance(raw, dict):
                    neighbor.update({key: raw[key] for key in (self.identity_key, *self.carries)
                                     if raw.get(key) is not None})
                    if is_group_name(neighbor.get(self.identity_key)):
                        # A group entry. A group name is not an admitted value, so it is never kept.
                        neighbor.update({self.identity_key: WITHHELD, GROUP_ENTRY: True})
                else:
                    neighbor["invalid"] = True
                neighbors.append(neighbor)
            families.append({"path": path, **{key: entry[key] for key in ("afi", "safi", "vrf")
                                              if entry.get(key) is not None},
                             "neighbors": neighbors})
        # Only the leaves the task wrote are coverage; alias spellings are named once.
        shape, leaf_paths = coverage_paths(
            args, _argspec_alias_paths(self.argspec_module, self.argspec_class), written)
        return self._capture_proof({"as_number": config.get("as_number"), "state": args.get("state"),
                                    "families": families, "shape": shape, "leaf_paths": leaf_paths})

    def family_cell(self, family):
        return c.Cell.from_dict({"vrf": family.get("vrf") or "default", "afi": family["afi"],
                                 "safi": family.get("safi") or self.safi_default})

    def supports(self, fields: dict[str, Any]) -> bool:
        shape = fields.get("shape")
        if not isinstance(shape, (list, tuple, set, frozenset)):
            return False
        return fields.get("state") in self.states and not self.invalid_fields(fields)

    def invalid_fields(self, fields: dict[str, Any]) -> tuple[str, ...]:
        """Name fields whose present values cannot become intent, or that the module discards."""
        invalid: list[str] = list(fields.get("alias_conflicts", ()))
        try:
            if _as_int(fields.get("as_number"), "config.as_number") is None:
                invalid.append("config.as_number")  # The module fails without it.
        except AdapterFieldError as error:
            invalid.append(error.field)
        families = fields.get("families")
        if not isinstance(families, (list, tuple)):
            return (*invalid, "config.address_family")
        keys = set()
        for index, family in enumerate(families):
            path = family.get("path") if isinstance(family, dict) else None
            path = path if isinstance(path, str) else f"config.address_family[{index}]"
            if not isinstance(family, dict) or not isinstance(family.get("neighbors"), (list, tuple)):
                invalid.append(path)
                continue
            if not isinstance(family.get("afi"), str) or not family["afi"]:
                invalid.append(f"{path}.afi")
            for name in ("safi", "vrf"):
                if name in family and (not isinstance(family[name], str) or not family[name]):
                    invalid.append(f"{path}.{name}")
            # The module keys families by afi and vrf alone: a second entry for the same pair
            # replaces the first before anything is sent, so the earlier entry's words are lost.
            key = (family.get("afi"), family.get("vrf") or "",
                   family.get("safi") if self.safi_in_key else None)
            if key in keys:
                invalid.append(path)
            keys.add(key)
            for number, neighbor in enumerate(family["neighbors"]):
                prefix = neighbor.get("path") if isinstance(neighbor, dict) else None
                prefix = prefix if isinstance(prefix, str) else f"{path}.{self.neighbor_key}[{number}]"
                if not isinstance(neighbor, dict) or neighbor.get("invalid"):
                    invalid.append(prefix)
                    continue
                group = _group_entry(neighbor, self.identity_key)
                if not is_canonical_ip(neighbor.get(self.identity_key)) and not group:
                    invalid.append(f"{prefix}.{self.identity_key}")
                if "activate" in neighbor and type(neighbor["activate"]) is not bool:
                    invalid.append(f"{prefix}.activate")
        return tuple(invalid)

    def _named(self, device, fields):
        for family in fields.get("families", ()):
            if not isinstance(family, dict) or not isinstance(family.get("afi"), str):
                continue
            for neighbor in family.get("neighbors", ()):
                if isinstance(neighbor, dict) and is_canonical_ip(neighbor.get(self.identity_key)):
                    yield SubjectKey(device, self.family_cell(family), neighbor[self.identity_key]), neighbor

    def proof_entry_problems(self, fields):
        problems = super().proof_entry_problems(fields)
        for index, family in enumerate(fields['families']):
            location = f'config.address_family[{index}]'
            if family.get('path') != location:
                problems.append('an address family has another source position')
            for number, neighbor in enumerate(family['neighbors']):
                if neighbor.get('path') != f'{location}.{self.neighbor_key}[{number}]':
                    problems.append('an address family neighbor has another source position')
        return problems

    def proof_entries(self, fields):
        for subject, neighbor in self._named('', fields):
            if 'activate' in neighbor:
                yield neighbor['path'], subject.cell, subject.key, neighbor

    def proof_source_links(self, path, fields):
        links = []
        for location, _cell, _key, _neighbor in self.proof_entries(fields):
            family = location.rsplit('.', 1)[0]
            if path == 'config.as_number':
                links.append((location, 'local_as', None))
            elif path in (location + '.' + self.identity_key, location + '.activate',
                          family + '.afi', family + '.safi', family + '.vrf'):
                links.append((location, 'activated', None))
        return links

    def subject_keys(self, device, fields):
        """Name transcript subjects even when a different leaf makes the task unsupported."""
        return tuple(subject for subject, _neighbor in self._named(device, fields))

    def unclaimed_reasons(self, fields: dict[str, Any]) -> UnclaimedReasons:
        """Name the leaves of each entry that names a peer group; it claims nothing."""
        families = fields.get("families")
        if fields.get("state") not in self.states or not isinstance(families, (list, tuple)):
            return UnclaimedReasons(None, {})
        return _entry_reasons(fields, {
            neighbor["path"]: GROUP_ENTRY
            for family in families if isinstance(family, dict) and isinstance(family.get("neighbors"), (list, tuple))
            for neighbor in family["neighbors"]
            if _group_entry(neighbor, self.identity_key) and isinstance(neighbor.get("path"), str)})

    def proof_withdrawn_rows(self, task, intents):
        return self._withdrawn_rows(task, intents, own_activation=True)

    def withdrawn_rows(self, task, intents):
        return self._withdrawn_rows(task, intents, own_activation=False)

    def _withdrawn_rows(self, task, intents, own_activation):
        """The rows of each entry that keeps no claim, as the composed run and its obligations show.

        An entry whose neighbor the run claims nothing about takes that reason, whether or not it
        sets activate. An entry without activate claims nothing itself: it stays verified only
        while another obligation names its neighbor in the same cell. A family none of whose
        entries keeps a claim has no subject in scope, so its afi, safi and vrf leaves say so.
        """
        fields, lost, entries, claims = task.to_dict()["fields"], _lost(intents), {}, False
        derived, written, selectors = _derived(intents), set(fields.get("leaf_paths") or ()), []
        composed = {item.subject: item for item in intents if item.category == CATEGORY.name}
        overwritten = []
        for family in fields.get("families") or ():
            kept = False
            for subject, neighbor in self._named(task.host, {"families": [family]}):
                if "activate" in neighbor and subject not in composed:
                    # A later rewrite retired the activation. Its absence claim never proves this entry.
                    entries[neighbor["path"]] = SUPERSEDED
                elif "activate" in neighbor and _recreated(task, composed[subject]):
                    # A later rewrite retired the neighbor and a later task wrote it again, also when
                    # converg claims nothing about it now.
                    entries[neighbor["path"]] = SUPERSEDED
                elif subject in lost:
                    entries[neighbor["path"]] = lost[subject]
                elif "activate" in neighbor and composed[subject].activated is not neighbor["activate"]:
                    # A later task wrote the other activation or reset it; the peer itself stays claimed.
                    kept = True
                    overwritten.append((task.sequence, f"{neighbor['path']}.activate",
                                        self._superseded(task.host, fields, neighbor, subject)))
                elif own_activation and "activate" not in neighbor:
                    entries[neighbor["path"]] = NO_ACTIVATION
                elif "activate" in neighbor or any(item.subject == subject for item in derived):
                    kept = True
                else:
                    entries[neighbor["path"]] = NO_ACTIVATION
            if not kept and isinstance(family, dict) and isinstance(family.get("path"), str):
                selectors.extend((task.sequence, f"{family['path']}.{name}", "no_subject_in_scope")
                                 for name in ("afi", "safi", "vrf") if f"{family['path']}.{name}" in written)
            claims = claims or kept
        return _withdrawn(task, fields, entries, not claims) + selectors + overwritten

    def _superseded(self, device, fields, neighbor, subject):
        """Why an entry's activation is not the final one: a later entry of the same task for the same
        peer in the same cell leaves another activation, or else a later task replaced it.

        The entries are taken in task order across every family, as composition takes them, so two
        spellings of one cell (an omitted vrf and `vrf: default`) are one cell here too.
        """
        named = list(self._named(device, fields))
        position = next(number for number, (_subject, item) in enumerate(named) if item is neighbor)
        later = [item["activate"] for other, item in named[position + 1:] if other == subject and "activate" in item]
        return LATER_ENTRY if later and later[-1] is not neighbor["activate"] else SUPERSEDED

    def to_assertions(self, device, fields, binding):
        invalid = self.invalid_fields(fields)
        if invalid:
            raise AdapterFieldError(invalid[0])
        if not self.supports(fields):
            raise AdapterFieldError("shape or state")
        local_as = _as_int(fields.get("as_number"), "config.as_number")
        produced = []
        for subject, neighbor in self._named(device, fields):
            # A neighbor entry that does not set activate claims nothing about this cell.
            if "activate" not in neighbor:
                continue
            produced.append(engine.assert_named(
                self.category, binding, subject,
                {"local_as": local_as, "activated": neighbor["activate"]}, fields["state"],
                resets=self.resets))
        return produced

    def to_intent(self, device, fields, binding):
        return self.to_assertions(device, fields, binding)


_AGE_FIELDS = frozenset({
    "seconds", "semantics", "granularity_seconds", "certified", "basis", "transition_epoch",
})
_SUMMARY_FIELDS = frozenset({"local_as", "neighbors"})
_NEIGHBOR_FIELDS = frozenset({"state", "remote_as", "prefixes"})


def _mapping(value, label, fields, *, allow_subset=False):
    if not isinstance(value, Mapping):
        raise ValueError(f"{label} must be an object")  # noqa: TRY004
    if not (set(value) <= fields if allow_subset else set(value) == fields):
        raise ValueError(f"{label} has invalid fields")
    return value


def _integer(value, label, *, minimum=0):
    if type(value) is not int or value < minimum:
        raise ValueError(f"{label} must be an integer of at least {minimum}")
    return value


def _as_number(value, label, *, optional=False):
    if optional and value is None:
        return
    number = _integer(value, label, minimum=1)
    if number > 4_294_967_295:
        raise ValueError(f"{label} exceeds the BGP autonomous system number range")


def _ipv4(value, label):
    if not is_canonical_ip(value):
        raise ValueError(f"{label} must be a canonical IP address")


def _safe_message(value, label):
    if (not isinstance(value, str) or not value or len(value) > 1024
            or any(char in value for char in "\n\r{}") or UNSAFE_MESSAGE.search(value)):
        raise ValueError(f"{label} is not safe evidence text")


def _validate_neighbor(value: Any, label: str) -> None:
    neighbor = _mapping(value, label, _NEIGHBOR_FIELDS | {"age", "raw_state"}, allow_subset=True)
    if not _NEIGHBOR_FIELDS <= set(neighbor):
        raise ValueError(f"{label} is missing neighbor fields")
    if "age" in neighbor:
        age = _mapping(neighbor["age"], f"{label}.age", _AGE_FIELDS)
        if age["semantics"] not in {
            "established_duration", "since_last_established", "never_established", "unknown",
        } or age["basis"] not in {"ios_duration", "eos_epoch"}:
            raise ValueError(f"{label}.age has invalid semantics or basis")
        if not isinstance(age["certified"], bool):
            raise ValueError(f"{label}.age.certified must be boolean")
        for name in ("seconds", "granularity_seconds", "transition_epoch"):
            if age[name] is not None and not finite_nonnegative(age[name]):
                raise ValueError(f"{label}.age.{name} must be finite and nonnegative")
    if neighbor["state"] not in {"Established", "Idle", "Idle (Admin)"}:
        raise ValueError(f"{label}.state is not normalized")
    if neighbor.get("raw_state") is not None:
        _safe_message(neighbor["raw_state"], f"{label}.raw_state")
    _as_number(neighbor["remote_as"], f"{label}.remote_as")
    prefixes = neighbor["prefixes"]
    if neighbor["state"] == "Established":
        _integer(prefixes, f"{label}.prefixes")
    elif prefixes is not None:
        raise ValueError(f"{label}.prefixes must be null when the state is Idle")


_SESSION_WORD = re.compile(r"[A-Za-z]{1,32}")
_FAMILY_NAME = re.compile(r"[A-Za-z0-9]{1,64}")
_KNOWN_FAMILY_FIELDS = frozenset({"afi_safi_state", "nlris_received", "nlris_accepted"})
KNOWN_FAMILIES = frozenset({"ipv4_unicast", "ipv6_unicast"})


def validate_activation(value: Any, label: str = "activation") -> None:
    """Admit only addresses, AS numbers, session words, family names and counts."""
    activation = _mapping(value, label, frozenset({"vrf", "local_as", "peers"}))
    if activation["vrf"] is not None:
        _safe_message(activation["vrf"], f"{label}.vrf")
    _as_number(activation["local_as"], f"{label}.local_as", optional=True)
    peers = activation["peers"]
    if not isinstance(peers, Mapping):
        raise ValueError(f"{label}.peers must be an object")  # noqa: TRY004
    for peer, data in peers.items():
        _ipv4(peer, f"{label}.peers key")
        item = _mapping(data, f"{label}.peers[{peer!r}]", frozenset({"remote_as", "session", "families"}))
        _as_number(item["remote_as"], f"{label}.peers[{peer!r}].remote_as")
        if not isinstance(item["session"], str) or not _SESSION_WORD.fullmatch(item["session"]):
            raise ValueError(f"{label}.peers[{peer!r}].session is not a session word")
        families = item["families"]
        if not isinstance(families, Mapping):
            raise ValueError(f"{label}.peers[{peer!r}].families must be an object")  # noqa: TRY004
        for name, family in families.items():
            if name in KNOWN_FAMILIES:
                known = _mapping(family, f"{label}.peers[{peer!r}].families.{name}", _KNOWN_FAMILY_FIELDS)
                if not isinstance(known["afi_safi_state"], str) or not _SESSION_WORD.fullmatch(known["afi_safi_state"]):
                    raise ValueError(f"{label}.peers[{peer!r}].families.{name} has no family state word")
                _integer(known["nlris_received"], f"{label}.peers[{peer!r}].families.{name}.nlris_received")
                _integer(known["nlris_accepted"], f"{label}.peers[{peer!r}].families.{name}.nlris_accepted")
            elif not isinstance(name, str) or not _FAMILY_NAME.fullmatch(name) or family != {}:
                raise ValueError(f"{label}.peers[{peer!r}] names a family that is not safe text")


def validate_summary(value: Any, label: str = "summary") -> None:
    summary = _mapping(value, label, _SUMMARY_FIELDS | {"vrf", "local_as_unreadable"}, allow_subset=True)
    if not _SUMMARY_FIELDS <= set(summary):
        raise ValueError(f"{label} is missing summary fields")
    if summary.get("vrf") is not None:
        _safe_message(summary["vrf"], f"{label}.vrf")
    _as_number(summary["local_as"], f"{label}.local_as", optional=True)
    if "local_as_unreadable" in summary and (
            summary["local_as_unreadable"] != "empty_ios_summary"
            or summary["local_as"] is not None or summary["neighbors"] != {}):
        raise ValueError(f"{label}.local_as_unreadable is invalid")
    neighbors = summary["neighbors"]
    if not isinstance(neighbors, Mapping):
        raise ValueError(f"{label}.neighbors must be an object")  # noqa: TRY004
    for peer, neighbor in neighbors.items():
        _ipv4(peer, f"{label}.neighbors key")
        _validate_neighbor(neighbor, f"{label}.neighbors[{peer!r}]")


# The BGP configuration read, under the secret rule. The value holds, per VRF, the process AS, the router ID
# address, two process switches, and per configured neighbor its remote AS, whether it is
# shut down, whether it holds a graceful shutdown line, whether it prints a shutdown line of its own inside
# an address family, whether it has a description, and the activation statements it prints per family.
# Nothing else of the configuration is kept: every other line, including
# `neighbor X password ...` and the description text, is dropped while parsing. Of a peer group's lines only one
# thing is kept, on each member: that the group holds a shutdown line the member may inherit. The group's name
# is never kept.
UNMODELLED_NEIGHBOR = "a neighbor line this parser does not model"
CONFIG_CLOSES = "P-BGP-config-neighbor-key"
# A peer template can give a neighbor any session setting, a shutdown line among them, and this parser
# reads no template. A template block or an inherit line therefore makes the whole read unreadable.
TEMPLATE_CONSTRUCT = "a peer template or a template inherit line, which this parser does not read"
TEMPLATE_DETAIL = ("the router bgp configuration uses a peer template, and converg does not read what a template "
                   "gives a neighbor, such as a shutdown line")
TEMPLATE_CLOSES = "P-BGP-config-template"
_TEMPLATE_FOOTERS = (["exit-peer-session"], ["exit-peer-policy"])
_CONFIG_SCOPE_FIELDS = frozenset({"local_as", "router_id", "log_neighbor_changes", "default_ipv4_unicast",
                                  "neighbors"})
_CONFIG_NEIGHBOR_FIELDS = frozenset({"remote_as", "shutdown", "description_present", "activated", "configured_through",
                                     "shutdown_graceful", "peer_group_shutdown", "family_shutdown"})
# Kept only when true, so a read without a graceful line, a group shutdown line or a family shutdown line
# projects as it did before.
_CONFIG_OPTIONAL = frozenset({"configured_through", "shutdown_graceful", "peer_group_shutdown", "family_shutdown"})
_CONFIG_FAMILY = re.compile(r"[a-z0-9][a-z0-9-]{0,31}(?: [a-z0-9][a-z0-9-]{0,31}){0,2}")
_CONFIG_ASN = re.compile(r"(\d{1,10})(?:\.(\d{1,5}))?")
# A one-word family header names unicast on IOS-XE and EOS.
_UNICAST_WORDS = frozenset({"ipv4", "ipv6", "vpnv4", "vpnv6"})


def _configured_peer(text):
    """The canonical address a neighbor line names, or None when it names something else."""
    try:
        address = ipaddress.ip_address(text)
    except ValueError:
        return None
    canonical = address.compressed
    # A scoped address (`fe80::1%Ethernet1`) keeps its scope in this form and fails the check.
    return canonical if is_canonical_ip(canonical) else None


def project_config(raw, pack_name, *, router_id, log_default, single_words, other_router_header, vrf_name=None):
    """Project `router bgp` configuration text to the typed value; never keep a line.

    ``router_id`` is the words before the address (`bgp router-id` on IOS, `router-id` on
    EOS); ``log_default`` is the platform's log-neighbor-changes setting when the block
    prints none; ``vrf_name`` admits the names of `vrf X` sub-blocks (EOS) and is None
    where VRF neighbors live in `address-family ... vrf X` blocks (IOS), which describe
    other cells and are not read.

    A neighbor line names a peer by address, or a peer group the block defines; a line
    naming anything else (an interface, a range) leaves the neighbor set incomplete, so
    the read carries one whole-read part, `unplaceable_line`, with fixed text. So does a peer
    template block, its footer or an inherit line: this parser reads no template, so it cannot
    say what a template gives a neighbor. Errors name the line number and the block (each
    column-zero line starts one), never the text.
    """
    where = f"{pack_name} could not read {CONFIG_READ}"
    if not isinstance(raw, str):
        raise PackError(f"{where}: the output is not text")
    lines = raw.split("\n")
    groups = {tokens[1] for tokens in (line.split() for line in lines)
              if len(tokens) in {3, 4} and tokens[0] == "neighbor" and _configured_peer(tokens[1]) is None
              and tokens[2:] in (["peer-group"], ["peer", "group"])}
    scopes, stack, block, local_as, unplaceable, template = {}, [], 0, None, False, False
    # The groups that hold a shutdown line of any form, and each scope's members of each group.
    inherited = {"shut": set(), "members": {}}

    def fail(number, reason):
        return PackError(f"{where}: line {number}, block {block}: {reason}")

    for number, line in enumerate(lines, 1):
        text = line.rstrip()
        stripped = text.strip()
        if "--More--" in line:
            raise fail(number, "incomplete output")
        if any((ord(char) < 32 and char != "\t") or ord(char) == 127 for char in line):
            raise fail(number, "incomplete output")
        if not stripped or stripped.startswith("!"):
            continue
        indent = len(text) - len(text.lstrip(" "))
        tokens = stripped.split()
        if indent == 0:
            block += 1
            if len(tokens) == 3 and tokens[:2] == ["router", "bgp"]:
                if local_as is not None:
                    raise fail(number, "a second router bgp block")
                local_as = _config_asn(tokens[2], fail, number)
                scopes["default"] = _config_scope()
                stack = [(0, "scope", "default", None)]
            elif other_router_header(tokens):
                # EOS can print other router blocks with its broader section filter.
                stack = [(0, "skip", None, None)]
            else:
                raise fail(number, "invalid block header")
            continue
        while stack and stack[-1][0] >= indent:
            stack.pop()
        if not stack:
            raise fail(number, "indented text before the first block")
        _depth, kind, name, family = stack[-1]
        if kind == "template":
            # A template's own lines are not read; the template already makes the read unreadable.
            stack.append((indent, "template", None, None))
            continue
        negated = tokens[0] == "no"
        words = tokens[1:] if negated else tokens
        if stack[0][1] != "skip" and words and (
            words[0] == "template" or words in _TEMPLATE_FOOTERS
            or (words[0] == "neighbor" and words[2:3] == ["inherit"])
        ):
            template = True
            stack.append((indent, "template", None, None))
            continue
        if stack[0][1] != "skip" and words and words[0] == "neighbor":
            if len(words) < 3:
                raise fail(number, "incomplete neighbor line")
            if words[1] != "interface":
                _config_neighbor_form(words[1], words[2:], negated, fail, number)
        if stack[0][1] != "skip" and len(tokens) == 1 and tokens[0] not in single_words:
            raise fail(number, "incomplete configuration line")
        if kind == "skip" or not words:
            stack.append((indent, "skip", None, None))
            continue
        scope = scopes[name]
        if words[0] == "neighbor":
            unplaceable |= not _config_neighbor(scope, words[1], words[2:], kind == "family", family, negated,
                                                groups, fail, number, inherited["members"].setdefault(name, {}),
                                                inherited["shut"])
        elif kind == "scope" and words[0] == "address-family" and not negated and len(words) >= 2:
            if "vrf" in words:
                stack.append((indent, "skip", None, None))
                continue
            stack.append((indent, "family", name, _config_family_name(words[1:])))
            continue
        elif kind == "scope" and words[0] == "vrf" and not negated and len(words) == 2 and vrf_name is not None:
            if name != "default" or not vrf_name(words[1]) or not _CONFIG_VRF.fullmatch(words[1]):
                raise fail(number, "a VRF block this parser cannot name")
            if words[1] in scopes:
                raise fail(number, "a second block for one VRF")
            scopes[words[1]] = _config_scope()
            stack.append((indent, "scope", words[1], None))
            continue
        elif kind == "scope" and words[:len(router_id)] == list(router_id) and len(words) == len(router_id) + 1:
            address = _configured_peer(words[-1])
            scope["router_id"] = address if not negated and address is not None and "." in address else None
        elif kind == "scope" and words == ["bgp", "log-neighbor-changes"]:
            scope["log_neighbor_changes"] = not negated
        elif kind == "scope" and words == ["bgp", "default", "ipv4-unicast"]:
            scope["default_ipv4_unicast"] = not negated
        stack.append((indent, "skip", None, None))
    value = {"vrfs": {}}
    process = scopes.get("default")
    for name, scope in scopes.items():
        log = scope["log_neighbor_changes"]
        default = scope["default_ipv4_unicast"]
        if name != "default":
            # A VRF that prints no setting of its own runs with the process setting.
            log = process["log_neighbor_changes"] if log is None else log
            default = process["default_ipv4_unicast"] if default is None else default
        value["vrfs"][name] = {
            "local_as": local_as, "router_id": scope["router_id"],
            "log_neighbor_changes": log_default if log is None else log,
            "default_ipv4_unicast": True if default is None else default,
            "neighbors": {peer: {**neighbor, "activated": dict(sorted(neighbor["activated"].items())),
                                 **({"peer_group_shutdown": True} if inherited["members"].get(name, {}).get(
                                     peer, set()) & inherited["shut"] else {})}
                          for peer, neighbor in sorted(scope["neighbors"].items())}}
    parts = ((c.Unreadable("", None, "unplaceable_line", UNMODELLED_NEIGHBOR, CONFIG_CLOSES),) if unplaceable else ()) + (
        (c.Unreadable("", None, "unplaceable_line", TEMPLATE_CONSTRUCT, TEMPLATE_CLOSES, TEMPLATE_DETAIL),)
        if template else ())
    return c.ParseResult(value, parts) if parts else value


def _config_scope():
    return {"router_id": None, "log_neighbor_changes": None, "default_ipv4_unicast": None, "neighbors": {}}


def _config_asn(text, fail, number):
    match = _CONFIG_ASN.fullmatch(text)
    if match is not None:
        high, low = match.groups()
        value = int(high) if low is None else (int(high) * 65536 + int(low) if int(high) <= 65535
                                               and int(low) <= 65535 else 0)
        if 1 <= value <= MAX_AS_NUMBER:
            return value
    raise fail(number, "an AS number this parser cannot read")


def _config_family_name(words):
    name = " ".join(words + ["unicast"] if len(words) == 1 and words[0] in _UNICAST_WORDS else words)
    return name if _CONFIG_FAMILY.fullmatch(name) else None


def _config_neighbor_form(key, rest, negated, fail, number):
    # Check syntax before discarding peer-group values or negated attributes.
    minimum = {
        "remote-as": 2, "shutdown": 1, "activate": 1, "description": 2,
        "password": 2, "peer-group": 1, "peer": 2, "send-community": 1,
        "maximum-routes": 2, "maximum-prefix": 2, "ebgp-multihop": 2,
        "update-source": 2, "route-map": 3, "prefix-list": 3,
        "next-hop-self": 1, "route-reflector-client": 1, "remove-private-as": 1,
        "soft-reconfiguration": 2, "timers": 3, "transport": 2,
        "bfd": 1, "allowas-in": 1, "default-originate": 1,
        "weight": 2, "local-as": 2, "ttl-security": 3,
        "filter-list": 3, "distribute-list": 3,
    }
    required = minimum.get(rest[0])
    if required is not None and len(rest) < (1 if negated and rest[0] == "description" else required):
        raise fail(number, "invalid neighbor form")
    if rest[0] == "shutdown":
        if _shutdown_form(rest) is None:
            raise fail(number, "invalid neighbor form")
    elif rest[0] in {"activate", "remote-as", "update-source"} and len(rest) != required:
        raise fail(number, "invalid neighbor form")


_NUMBER = re.compile(r"[0-9]{1,10}")
_COMMUNITY = re.compile(r"[0-9]{1,10}(?::[0-9]{1,5})?")


def _shutdown_form(rest):
    """`plain` or `graceful` for the words of a neighbor shutdown line, or None for any other form.

    The IOS collection's bgp_global template writes `shutdown`, then an optional `graceful N`, an
    optional `community C` and an optional `local-preference`, each on its own (11.4.2 and 11.7.0).
    IOS prints a local preference with its value. A graceful line keeps the session up until its
    timer ends, so it is never read as an administrative shutdown. A line with the other options and
    no graceful is still a shutdown line; what IOS does with it is not measured, so it is read as a
    plain one, which only ever fails the claim that the neighbor holds no shutdown line.
    """
    if rest[:1] != ["shutdown"]:
        return None
    graceful = len(rest) >= 3 and rest[1] == "graceful" and _NUMBER.fullmatch(rest[2]) is not None
    tail = rest[3:] if graceful else rest[1:]
    if tail[:1] == ["community"]:
        if len(tail) < 2 or not _COMMUNITY.fullmatch(tail[1]):
            return None
        tail = tail[2:]
    if tail[:1] == ["local-preference"]:
        tail = tail[2:] if len(tail) > 1 and _NUMBER.fullmatch(tail[1]) else tail[1:]
    if tail:
        return None
    return "graceful" if graceful else "plain"


def _config_neighbor(scope, key, rest, in_family, family, negated, groups, fail, number, members, shut_groups):
    """Record one neighbor line; False when the line names no peer this parser can key.

    Any line about a peer makes it a configured neighbor of the scope, so a neighbor
    printed only in an activation statement is still listed. `members` collects the groups
    each peer of the scope joins, and `shut_groups` the groups that print a shutdown line.
    """
    if key == "interface":
        return False
    _config_neighbor_form(key, rest, negated, fail, number)
    peer = _configured_peer(key)
    if peer is None:
        # A peer group's own lines describe no neighbor; anything else cannot be keyed. A group's
        # shutdown line, of any form, may reach its members, so only that the group has one is kept.
        if key in groups and not negated and rest[0] == "shutdown":
            shut_groups.add(key)
        return key in groups
    neighbor = scope["neighbors"].setdefault(
        peer, {"remote_as": None, "shutdown": False, "description_present": False, "activated": {},
               "configured_through": "activation_only"})
    membership = (len(rest) == 2 and rest[0] == "peer-group") or (len(rest) == 3 and rest[:2] == ["peer", "group"])
    if membership and not negated:
        members.setdefault(peer, set()).add(rest[-1])
    if in_family:
        # A family whose header this parser cannot name keeps the neighbor, not the statement.
        if rest == ["activate"] and family is not None:
            neighbor["activated"][family] = not negated
        elif rest[0] == "shutdown" and not negated:
            # The neighbor's own shutdown line, printed in a family. How IOS applies it to the
            # session is not measured, so only that the neighbor holds one is kept.
            neighbor["family_shutdown"] = True
        return True
    if not membership:
        neighbor["configured_through"] = "neighbor_lines"
    elif neighbor["configured_through"] == "activation_only":
        neighbor["configured_through"] = "peer_group"
    if negated:
        return True
    if rest[0] == "remote-as":
        if neighbor["remote_as"] is not None or len(rest) < 2:
            raise fail(number, "a second or empty remote-as for one neighbor")
        neighbor["remote_as"] = _config_asn(rest[1], fail, number)
    elif rest[0] == "shutdown" and _shutdown_form(rest) == "graceful":
        # Never an administrative shutdown: the session stays up until the timer ends.
        neighbor["shutdown_graceful"] = True
    elif rest[0] == "shutdown":
        neighbor["shutdown"] = True
    elif rest[0] == "description":
        neighbor["description_present"] = True
    return True


def validate_config(value: Any, label: str = "bgp configuration") -> None:
    """Admit only the typed projection: names, addresses, AS numbers, booleans and family names."""
    config = _mapping(value, label, frozenset({"vrfs"}))
    if not isinstance(config["vrfs"], Mapping):
        raise ValueError(f"{label}.vrfs must be an object")  # noqa: TRY004
    for name, scope in config["vrfs"].items():
        if not isinstance(name, str) or not _CONFIG_VRF.fullmatch(name):
            raise ValueError(f"{label}.vrfs key is not a VRF name")
        where = f"{label}.vrfs[{name!r}]"
        item = _mapping(scope, where, _CONFIG_SCOPE_FIELDS)
        _as_number(item["local_as"], f"{where}.local_as", optional=True)
        if item["router_id"] is not None and not (
                isinstance(item["router_id"], str) and "." in item["router_id"] and is_canonical_ip(item["router_id"])):
            raise ValueError(f"{where}.router_id must be an IPv4 address")
        for flag in ("log_neighbor_changes", "default_ipv4_unicast"):
            if type(item[flag]) is not bool:
                raise ValueError(f"{where}.{flag} must be boolean")
        if not isinstance(item["neighbors"], Mapping):
            raise ValueError(f"{where}.neighbors must be an object")  # noqa: TRY004
        for peer, data in item["neighbors"].items():
            _ipv4(peer, f"{where}.neighbors key")
            neighbor = _mapping(data, f"{where}.neighbors[{peer!r}]", _CONFIG_NEIGHBOR_FIELDS, allow_subset=True)
            if not _CONFIG_NEIGHBOR_FIELDS - _CONFIG_OPTIONAL <= set(neighbor):
                raise ValueError(f"{where}.neighbors[{peer!r}] is missing required fields")
            for flag in ("shutdown_graceful", "peer_group_shutdown", "family_shutdown"):
                if flag in neighbor and neighbor[flag] is not True:
                    raise ValueError(f"{where}.neighbors[{peer!r}].{flag} must be true when present")
            if "configured_through" in neighbor and (
                    not isinstance(neighbor["configured_through"], str) or neighbor["configured_through"] not in CONFIGURED_THROUGH):
                raise ValueError(f"{where}.neighbors[{peer!r}].configured_through has an invalid value")
            _as_number(neighbor["remote_as"], f"{where}.neighbors[{peer!r}].remote_as", optional=True)
            for flag in ("shutdown", "description_present"):
                if type(neighbor[flag]) is not bool:
                    raise ValueError(f"{where}.neighbors[{peer!r}].{flag} must be boolean")
            if not isinstance(neighbor["activated"], Mapping) or any(
                    not isinstance(family, str) or not _CONFIG_FAMILY.fullmatch(family) or type(state) is not bool
                    for family, state in neighbor["activated"].items()):
                raise ValueError(f"{where}.neighbors[{peer!r}].activated must map family names to booleans")


# The IOS neighbor detail read, `show ip bgp neighbors P`, under the secret rule. The value holds, for the
# one neighbor the output describes, its remote AS, its session state and whether a graceful shutdown
# timer runs. Every other line is dropped while parsing. The forms below are the captured ones (the lab
# device, IOS XE 17.06.05, 45 unfiltered reads): every line that holds `shut` in them is one of the four lines
# here, a complete record holds one state line, and it ends with one of the two record ends.
DETAIL_VALUES = frozenset({"running", "none", "unknown_line", "incomplete"})
_DETAIL_HEADER = re.compile(r"BGP neighbor is (?P<peer>[^,\s]+),  remote AS (?P<asn>[0-9.]{1,16}), (?:external|internal) link")
_DETAIL_STATE = re.compile(r"  BGP state = (?P<word>[A-Za-z]+), (?P<direction>up|down) for [0-9a-z:]+")
_DETAIL_WORDS = frozenset({"Idle", "Connect", "Active", "OpenSent", "OpenConfirm", "Established"})
_DETAIL_ADMIN = " Administratively shut down"
_DETAIL_TIMER = re.compile(r"  Graceful Shutdown Timer running, schedule to reset the peer in \d{2}:\d{2}:\d{2} seconds")
_DETAIL_ATTRIBUTE = re.compile(r"  Graceful Shutdown (?:Community|Localpref) set to \d{1,10}")
_DETAIL_ENDS = (re.compile(r"TCP Semaphore +0x[0-9A-F]+ +FREE"), re.compile(r"  No active TCP connection"))


def _ordered_detail_sections(content, sections):
    previous = 0
    for pattern in sections:
        positions = [index for index, line in enumerate(content) if re.fullmatch(pattern, line)]
        if len(positions) != 1 or positions[0] <= previous:
            return False
        previous = positions[0]
    return True


def _detail_shape(content, state, peer):
    """Require ordered sections of the measured form, not header/footer alone.

    This rejects incomplete projections; it does not authenticate raw device text.
    The binding certifies only the default IPv4-unicast cell.
    """
    sections = (
        r"  BGP version 4, remote router ID [0-9.]+",
        _DETAIL_STATE.pattern,
        r"  Last update received: .+",
        r"  Neighbor sessions:",
        rf"    {1 if state == 'Established' else 0} active, is not multisession capable \(disabled\)",
        r"  Do log neighbor state changes \(via global configuration\)",
        r"  Default minimum time between advertisement runs is [0-9]+ seconds",
        r" For address family: IPv4 Unicast",
        r"  BGP table version [0-9]+, neighbor version [0-9]+/[0-9]+",
        r"  Output queue size : [0-9]+",
        r"  Prefix activity: +---- +----",
        r"  Connections established [0-9]+; dropped [0-9]+",
        r"  Last reset .+",
        r"  SSO is disabled",
    )
    if not _ordered_detail_sections(content, sections):
        return False
    families = [line for line in content if re.match(r"For\s+address\s+family\b", line.lstrip(), re.IGNORECASE)]
    if families != [" For address family: IPv4 Unicast"]:
        return False
    if state == "Established":
        # Scope repeated counter labels (notably Total) to the pre-family block.
        # An Established record cannot omit capabilities or message statistics.
        prefix = content[:content.index(" For address family: IPv4 Unicast")]
        required = (
            r"  Neighbor capabilities:",
            r"    Route refresh: advertised and received\(new\)",
            r"    Four-octets ASN Capability: advertised and received",
            r"    Address family IPv4 Unicast: advertised and received",
            r"    Stateful switchover support enabled: NO for session 1",
            r"  Message statistics:",
            r"    InQ depth is [0-9]+",
            r"    OutQ depth is [0-9]+",
            *(rf"    {label}: +[0-9]+ +[0-9]+" for label in (
                "Opens", "Notifications", "Updates", "Keepalives", "Route Refresh", "Total")),
            r"  Do log neighbor state changes \(via global configuration\)",
        )
        if not _ordered_detail_sections(prefix, required):
            return False
        states = [line for line in content if re.match(r"Connection\s+state\b", line.lstrip(), re.IGNORECASE)]
        if len(states) != 1 or re.fullmatch(
                r"Connection state is ESTAB, I/O status: [0-9]+, unread input bytes: [0-9]+", states[0]) is None:
            return False
        for label in ("Local", "Foreign"):
            endpoints = [line for line in content if re.match(rf"{label}\s+host\b", line.lstrip(), re.IGNORECASE)]
            endpoint = re.fullmatch(rf"{label} host: ([0-9.]+), {label} port: ([0-9]{{1,5}})",
                                    endpoints[0]) if len(endpoints) == 1 else None
            if (endpoint is None or _configured_peer(endpoint[1]) != endpoint[1]
                    or not 1 <= int(endpoint[2]) <= 65535 or (label == "Foreign" and endpoint[1] != peer)):
                return False
        transport = (
            r"  SSO is disabled", re.escape(states[0]),
            r"Local host: [0-9.]+, Local port: [0-9]+",
            r"Foreign host: [0-9.]+, Foreign port: [0-9]+",
            r"Connection tableid \(VRF\): 0",
        )
        sessions = [line for line in content if re.match(r"Session\s*:", line.lstrip(), re.IGNORECASE)]
        return (sessions == [f"  Session: {peer}"]
                and _ordered_detail_sections(content, transport)
                and not any("no active tcp connection" in line.lower() for line in content)
                and _DETAIL_ENDS[0].fullmatch(content[-1]) is not None)
    return (_DETAIL_ENDS[1].fullmatch(content[-1]) is not None
            and not any(line.lower().startswith("connection state") for line in content))


def parse_neighbor_detail(raw):
    """Project `show ip bgp neighbors P` to the typed detail value; never keep a line.

    An output that does not start with one neighbor's header names no neighbor. For the neighbor it
    names, `graceful_timer` is `running` when the timer line is present, `none` only when the record is
    complete, holds no shutdown line other than the administrative one, and shows the session
    Established or administratively shut down, `unknown_line` when a line
    about shutdown is not one of the captured forms, and `incomplete` otherwise. The state is kept only
    when the record is read as running or none.
    """
    where = f"converg could not read {NEIGHBOR_DETAIL_READ}"
    if not isinstance(raw, str):
        raise PackError(f"{where}: the output is not text")
    lines = [line.rstrip() for line in raw.split("\n")]
    for number, line in enumerate(lines, 1):
        if "--More--" in line or any((ord(char) < 32 and char != "\t") or ord(char) == 127 for char in line):
            raise PackError(f"{where}: line {number}: incomplete output")
    content = [line for line in lines if line.strip()]
    header = _DETAIL_HEADER.fullmatch(content[0]) if content else None
    headers = [line for line in content if re.match(r"BGP\s+neighbor\s+is\b", line.lstrip(), re.IGNORECASE)]
    if header is None or len(headers) != 1:
        return {"neighbors": {}}
    peer, remote_as = _configured_peer(header["peer"]), _detail_asn(header["asn"])
    if peer is None or peer != header["peer"] or "." not in peer or remote_as is None:
        return {"neighbors": {}}
    # Explicit context must agree with this default-cell read, even when the
    # header itself is valid. Unknown VRF forms cannot establish timer absence.
    if any(re.search(r"\bvrf\b", line, re.IGNORECASE) and line != "Connection tableid (VRF): 0" for line in content):
        return {"neighbors": {}}
    # Count every state line before checking syntax, including malformed casing.
    state_lines = [line for line in content if re.match(r"BGP\s+state\b", line.lstrip(), re.IGNORECASE)]
    states = [match for match in map(_DETAIL_STATE.fullmatch, state_lines) if match is not None]
    timers = sum(_DETAIL_TIMER.fullmatch(line) is not None for line in content)
    attributes = sum(_DETAIL_ATTRIBUTE.fullmatch(line) is not None for line in content)
    admin = sum(line == _DETAIL_ADMIN for line in content)
    unknown = sum("shut" in line.lower() for line in content) - timers - attributes - admin
    state = None
    if (len(state_lines) == len(states) == 1 and states[0]["word"] in _DETAIL_WORDS
            and states[0]["direction"] == ("up" if states[0]["word"] == "Established" else "down")):
        state = "Established" if states[0]["word"] == "Established" else "Idle"
        if admin:
            # Captured only beside `BGP state = Idle`; beside any other state it is not the captured form.
            unknown += states[0]["word"] != "Idle"
            state = "Idle (Admin)"
    complete = state is not None and _detail_shape(content, state, peer)
    if unknown or timers > 1 or admin > 1 or (attributes and not timers) or (admin and timers):
        timer = "unknown_line"
    elif timers:
        # Positive evidence, also in a record cut short.
        timer = "running"
    else:
        # Only an Established or an administratively shut down record was captured without a
        # timer. A record in another state is not the captured form, so it proves no absence.
        timer = "none" if complete and state != "Idle" else "incomplete"
    record = {"remote_as": remote_as, "graceful_timer": timer}
    if state is not None and timer in {"running", "none"}:
        record["state"] = state
    return {"neighbors": {peer: record}}


def _detail_asn(text):
    match = _CONFIG_ASN.fullmatch(text)
    if match is None:
        return None
    high, low = match.groups()
    value = int(high) if low is None else (int(high) * 65536 + int(low) if int(high) <= 65535 and int(low) <= 65535
                                           else 0)
    return value if 1 <= value <= MAX_AS_NUMBER else None


def validate_neighbor_detail(value: Any, label: str = "bgp neighbor detail") -> None:
    """Admit only the typed detail projection: one address, an AS number, a state word and a timer word."""
    detail = _mapping(value, label, frozenset({"neighbors"}))
    neighbors = detail["neighbors"]
    if not isinstance(neighbors, Mapping) or len(neighbors) > 1:
        raise ValueError(f"{label}.neighbors must be an object with at most one neighbor")
    for peer, data in neighbors.items():
        _ipv4(peer, f"{label}.neighbors key")
        if "." not in peer:
            raise ValueError(f"{label}.neighbors key must be an IPv4 address")
        where = f"{label}.neighbors[{peer!r}]"
        record = _mapping(data, where, frozenset({"remote_as", "graceful_timer", "state"}), allow_subset=True)
        if not {"remote_as", "graceful_timer"} <= set(record):
            raise ValueError(f"{where} is missing required fields")
        _as_number(record["remote_as"], f"{where}.remote_as")
        if not isinstance(record["graceful_timer"], str) or record["graceful_timer"] not in DETAIL_VALUES:
            raise ValueError(f"{where}.graceful_timer has an invalid value")
        if "state" in record and (record["graceful_timer"] not in {"running", "none"} or not isinstance(
                record["state"], str) or record["state"] not in {"Established", "Idle", "Idle (Admin)"}):
            raise ValueError(f"{where}.state has an invalid value")
