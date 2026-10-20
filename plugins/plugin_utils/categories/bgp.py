# SPDX-License-Identifier: GPL-3.0-or-later
"""BGP adapters, declarations, certified facts, and obligation derivation."""

from __future__ import annotations

import hashlib
import re
from collections.abc import Mapping
from dataclasses import replace
from types import MappingProxyType
from typing import Any

from ansible_collections.converg.verify.plugins.plugin_utils import engine, packs
from ansible_collections.converg.verify.plugins.plugin_utils.adapting import (
    AdapterFieldError,
    _argspec_alias_paths,
    coverage_paths,
)
from ansible_collections.converg.verify.plugins.plugin_utils.addresses import is_canonical_ip
from ansible_collections.converg.verify.plugins.plugin_utils.contract import SubjectKey
from ansible_collections.converg.verify.plugins.plugin_utils.evidence_text import UNSAFE_MESSAGE
from ansible_collections.converg.verify.plugins.plugin_utils.obligations import (
    ObligationDerivationError,
    ObligationIdCollision,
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


def omega(intents, identifier=None):
    """Derive every summary-answerable obligation implied by the intent."""
    derived = []
    by_id = {}
    local_as_by_device: dict[str, int] = {}

    for intent in intents:
        dimensions = intent.cell.to_dict()
        if (set(dimensions) != set(CATEGORY.cells) or dimensions.get("afi") not in {"ipv4", "ipv6"}
                or dimensions.get("safi") != "unicast"):
            raise ObligationDerivationError("BGP has no certified read for this cell")
        # An address family task names the neighbor by its activation alone; the
        # activation read lists only configured neighbors, so that statement implies presence.
        if intent.present is None and intent.activated is None:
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
        if intent.remote_as is None and intent.activated is None:
            raise ObligationDerivationError(
                f"intent for {intent.device} neighbor {intent.peer} has no remote_as"
            )
        existing_local_as = local_as_by_device.get(intent.device)
        if existing_local_as is not None and existing_local_as != intent.local_as:
            raise ObligationDerivationError(
                f"conflicting local_as for {intent.device}: "
                f"{existing_local_as} and {intent.local_as}"
            )
        local_as_by_device[intent.device] = intent.local_as

    def add(item) -> None:
        existing = by_id.get(item.obligation_id)
        if existing is None:
            by_id[item.obligation_id] = item
            derived.append(item)
            return
        if existing != item:
            raise ObligationIdCollision(
                f"obligation id {item.obligation_id} identifies both "
                f"{existing.kind} for {existing.device} neighbor {existing.peer} and "
                f"{item.kind} for {item.device} neighbor {item.peer}"
            )

    process_devices: set[tuple] = set()
    for intent in intents:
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
        if intent.remote_as is None:
            # An activation statement alone never claims a remote AS it was not told.
            continue

        session_kind = _SESSION_KIND_BY_ENABLED[intent.enabled]
        expected = (
            {"remote_as": intent.remote_as}
            if session_kind in {SESSION_ESTABLISHED, SESSION_ADMIN_DOWN}
            else {}
        )
        add(
            _make(
                intent.device,
                session_kind,
                intent.peer,
                expected,
                intent.cell,
            )
        )

    return derived


def for_device(items, device):
    """Select obligations for one device without changing their order."""
    return [item for item in items if item.device == device]


from ansible_collections.converg.verify.plugins.plugin_utils import contract as c

CELL = c.Cell((("vrf", "default"), ("afi", "ipv4"), ("safi", "unicast")))


def _asn(value):
    return type(value) is int and 0 <= value <= (1 << 32) - 1


def _boolean(value):
    return type(value) is bool


FIELDS = (
    c.FactField("key", c.Role.KEY, lambda v: isinstance(v, str)),
    c.FactField("local_as", c.Role.CONFIG, lambda v: v is None or _asn(v)),
    c.FactField("remote_as", c.Role.CONFIG, _asn, optional=True),
    c.FactField("present", c.Role.CONFIG, _boolean),
    c.FactField("activated", c.Role.CONFIG, _boolean, optional=True),
    c.FactField("state", c.Role.STATE, optional=True, values={"Established", "Idle", "Idle (Admin)"}),
    c.FactField("prefixes", c.Role.COUNTER, lambda v: v is None or type(v) is int, True),
    c.FactField("age", c.Role.WITNESS, lambda v: v is None or isinstance(v, Mapping), True),
)


def _declared(name):
    return next(field for field in FIELDS if field.name == name)


ACTIVATION_READ = "bgp.activation"
_FAMILY_NAMES = {"ipv4": "IPv4 unicast", "ipv6": "IPv6 unicast"}


def _whole_part(unreadable, read_id):
    return next((part for part in (unreadable or {}).get(read_id, ())
                 if part.key == "" and part.fields is None), None)


def decode(device, values, cell=CELL, unreadable=None):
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
            raise ValueError(f"normalized neighbor {peer} has invalid state {state!r}")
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
    return c.FamilyFacts(tuple(records), process_fact(device, value, cell))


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
    return c.FactRecord(c.SubjectKey(device, cell, ""), FIELDS,
                        {"key": "", "local_as": value.get("local_as"), "present": True})


ATTRIBUTES = (
    c.Attribute("local_as", c.Kind.SCALAR, _asn, "32 bit AS", reject_conflict=True),
    c.Attribute("remote_as", c.Kind.SCALAR, _asn, "32 bit AS", reject_conflict=True),
    c.Attribute("present", c.Kind.PRESENCE, _boolean, "boolean"),
    c.Attribute("enabled", c.Kind.SCALAR, _boolean, "boolean"),
    c.Attribute("activated", c.Kind.SCALAR, _boolean, "boolean"),
)


def rows_for(obligation):
    """The conjuncts of each legacy obligation group, with explicit evidence ceilings."""
    subject = obligation.subject
    expected = obligation.expected
    if not set(expected) <= {"local_as", "remote_as"}:
        raise ValueError("BGP expectation has undeclared fields")
    if any(not _asn(value) or value < 1 for value in expected.values()):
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
    remote = replace(row("remote_as", expected.get("remote_as"),
                         detail=f"neighbor {peer} reports a different remote AS"),
                     missing_detail=f"neighbor {peer} has no row in the {family} summary "
                     f"on {subject.device}; it is either not configured or not activated in "
                     f"{family}, and this read cannot tell which.")
    # A configured peer that is not activated is listed only by the activation read, so its
    # remote AS is read there.
    configured = (replace(row("remote_as", expected.get("remote_as"), read_id=ACTIVATION_READ,
                              detail=f"neighbor {peer} reports a different remote AS"),
                          missing_detail=f"neighbor {peer} is not configured in VRF {vrf}"),
                  ) if "remote_as" in expected else ()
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
        SESSION_ESTABLISHED: (
            remote,
            row("state", "Established", code="CONVERGENCE_TIMEOUT",
                detail=f"the session to {peer} did not reach Established", temporal="stable", witness="age"),
        ),
        SESSION_ADMIN_DOWN: (
            remote,
            row("state", "Idle (Admin)", temporal="samples",
                detail=f"neighbor {peer} lacks administrative shutdown evidence; "
                "non-establishment alone cannot distinguish shutdown from connection failure"),
        ),
    }
    if obligation.kind == NEIGHBOR_ABSENT:
        raise ValueError("the address family summary cannot prove that a neighbor configuration is absent")
    if obligation.kind not in rules:
        raise ValueError(f"converg has no evaluation rule for obligation kind {obligation.kind!r}")
    result = rules[obligation.kind]
    for item in result:
        if item.field in {"local_as", "remote_as"} and not _asn(item.expected.value):
            raise ValueError(f"obligation {obligation.obligation_id} has no valid {item.field} expectation")
    return result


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
    creatable=True, conflicts=conflicts,
)


MAX_AS_NUMBER = (1 << 32) - 1
WITHHELD = "VALUE_SPECIFIED_IN_NO_LOG_PARAMETER"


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


class BgpGlobalAdapter:
    """Adapter for one vendor's BGP global resource module."""

    states = frozenset({"merged"})
    # A replaced global task would reset every unnamed attribute of its neighbors.
    resets = None
    state_reasons = MappingProxyType({
        "replaced": "Under replaced the whole router bgp block is replaced, so unnamed neighbors "
                    "are removed; proving their absence needs the configuration read.",
        "deleted": "Neighbor removal needs the configuration read; it lands with the BGP deletion pass.",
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
        vrf_list_key: str | None = None,
    ) -> None:
        self.action = action
        self.platform = packs.for_action(action).platform
        self.category = CATEGORY
        self.neighbor_key = neighbor_key
        self.shutdown_is_dict = shutdown_is_dict
        self.argspec_module = argspec_module
        self.argspec_class = argspec_class
        self.vrf_list_key = vrf_list_key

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

            shutdown = raw_neighbor.get("shutdown")
            if self.shutdown_is_dict:
                if isinstance(shutdown, dict) and shutdown.get("set") is not None:
                    neighbor["shutdown"] = {"set": shutdown["set"]}
            elif shutdown is not None:
                neighbor["shutdown"] = shutdown
            neighbors.append(neighbor)

        invalid_vrfs = []
        if self.vrf_list_key is not None:
            for index, vrf in enumerate(config.get(self.vrf_list_key) or []):
                prefix = f"config.{self.vrf_list_key}[{index}]"
                if not isinstance(vrf, dict) or not isinstance(vrf.get("vrf"), str) or not vrf["vrf"]:
                    invalid_vrfs.append(f"{prefix}.vrf")
                    continue
                nested = self.extract({"config": {self.neighbor_key: vrf.get(self.neighbor_key)},
                                       "state": args.get("state")})
                for number, neighbor in enumerate(nested["neighbors"]):
                    neighbors.append({**neighbor, "vrf": vrf["vrf"],
                                      "path": f"{prefix}.{self.neighbor_key}[{number}]"})

        ignored = _argspec_alias_paths(self.argspec_module, self.argspec_class)
        shape, leaf_paths = coverage_paths(args, ignored, written)
        return {
            "as_number": config.get("as_number"),
            "state": args.get("state"),
            "neighbors": neighbors,
            "shape": shape,
            "leaf_paths": leaf_paths,
            **({"invalid_vrfs": invalid_vrfs} if invalid_vrfs else {}),
        }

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
            if not is_canonical_ip(peer):
                invalid.append(f"{prefix}.neighbor_address")
            try:
                _as_int(neighbor.get("remote_as"), f"{prefix}.remote_as")
            except AdapterFieldError as error:
                invalid.append(error.field)
        return tuple(invalid)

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
    def neighbor_cell(neighbor):
        return c.Cell.from_dict({**CELL.to_dict(), "vrf": neighbor.get("vrf", "default")})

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
        for index, neighbor in enumerate(fields["neighbors"]):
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
            produced.append(
                engine.assert_named(
                    self.category, binding,
                    SubjectKey(device, self.neighbor_cell(neighbor), neighbor["neighbor_address"]),
                    values, fields["state"],
                )
            )
        return produced

    def to_intent(self, device, fields, binding):
        return self.to_assertions(device, fields, binding)


class BgpAddressFamilyAdapter:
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
                else:
                    neighbor["invalid"] = True
                neighbors.append(neighbor)
            families.append({"path": path, **{key: entry[key] for key in ("afi", "safi", "vrf")
                                              if entry.get(key) is not None},
                             "neighbors": neighbors})
        # Only the leaves the task wrote are coverage; alias spellings are named once.
        shape, leaf_paths = coverage_paths(
            args, _argspec_alias_paths(self.argspec_module, self.argspec_class), written)
        return {"as_number": config.get("as_number"), "state": args.get("state"),
                "families": families, "shape": shape, "leaf_paths": leaf_paths}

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
                if not is_canonical_ip(neighbor.get(self.identity_key)):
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

    def subject_keys(self, device, fields):
        """Name transcript subjects even when a different leaf makes the task unsupported."""
        return tuple(subject for subject, _neighbor in self._named(device, fields))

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
    summary = _mapping(value, label, _SUMMARY_FIELDS | {"vrf"}, allow_subset=True)
    if not _SUMMARY_FIELDS <= set(summary):
        raise ValueError(f"{label} is missing summary fields")
    if summary.get("vrf") is not None:
        _safe_message(summary["vrf"], f"{label}.vrf")
    _as_number(summary["local_as"], f"{label}.local_as", optional=True)
    neighbors = summary["neighbors"]
    if not isinstance(neighbors, Mapping):
        raise ValueError(f"{label}.neighbors must be an object")  # noqa: TRY004
    for peer, neighbor in neighbors.items():
        _ipv4(peer, f"{label}.neighbors key")
        _validate_neighbor(neighbor, f"{label}.neighbors[{peer!r}]")
