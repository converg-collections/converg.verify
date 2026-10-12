# SPDX-License-Identifier: GPL-3.0-or-later
"""BGP adapters, declarations, certified facts, and obligation derivation."""

from __future__ import annotations

import hashlib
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
IPV4_UNICAST_ACTIVE = "bgp.neighbor.ipv4_unicast_active"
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
        if intent.present is None:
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
        if intent.remote_as is None:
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
        add(
            _make(
                intent.device,
                NEIGHBOR_CONFIGURED,
                intent.peer,
                {"remote_as": intent.remote_as},
                intent.cell,
            )
        )
        if intent.ipv4_unicast:
            add(_make(intent.device, IPV4_UNICAST_ACTIVE, intent.peer, {}, intent.cell))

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
    c.FactField("state", c.Role.STATE, optional=True, values={"Established", "Idle", "Idle (Admin)"}),
    c.FactField("prefixes", c.Role.COUNTER, lambda v: v is None or type(v) is int, True),
    c.FactField("age", c.Role.WITNESS, lambda v: v is None or isinstance(v, Mapping), True),
)


def _declared(name):
    return next(field for field in FIELDS if field.name == name)


def decode(device, values, cell=CELL, unreadable=None):
    value = values["bgp.summary"]
    if not isinstance(value, Mapping) or not isinstance(value.get("neighbors"), Mapping):
        raise TypeError("the normalized observation has no neighbors mapping")
    whole = next((part for part in (unreadable or {}).get("bgp.summary", ())
                  if part.key == "" and part.fields is None), None)
    if whole is not None:
        return c.FamilyFacts((), replace(process_fact(device, value, cell), unreadable=frozenset({"*"}),
                                         unreadable_reasons={"*": whole.reason}),
                             enumerated=False)
    if value.get("vrf", "default") != cell.to_dict().get("vrf"):
        raise ValueError("BGP read VRF differs from the requested cell")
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
        records.append(
            c.FactRecord(
                c.SubjectKey(device, cell, peer), FIELDS,
                {"key": peer, "local_as": value.get("local_as"), "present": True,
                 "remote_as": neighbor.get("remote_as"), "state": state, "prefixes": prefixes,
                 "age": neighbor.get("age")},
            )
        )
    return c.FamilyFacts(tuple(records), process_fact(device, value, cell))


def process_fact(device, value, cell=CELL):
    return c.FactRecord(c.SubjectKey(device, cell, ""), FIELDS,
                        {"key": "", "local_as": value.get("local_as"), "present": True})


ATTRIBUTES = (
    c.Attribute("local_as", c.Kind.SCALAR, _asn, "32 bit AS", reject_conflict=True),
    c.Attribute("remote_as", c.Kind.SCALAR, _asn, "32 bit AS", reject_conflict=True),
    c.Attribute("present", c.Kind.PRESENCE, _boolean, "boolean"),
    c.Attribute("enabled", c.Kind.SCALAR, _boolean, "boolean"),
    c.Attribute("ipv4_unicast", c.Kind.SCALAR, _boolean, "boolean"),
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
            temporal="point", witness=None):
        return c.Row(subject, field, c.Equals(value), c.Polarity.ASSERTED, temporal,
                     c.evidence_ceiling(FIELDS, field, witness=witness), f"{read_id} / {field}",
                     code, detail, witness=witness, missing_code=code)
    from dataclasses import replace

    remote = replace(row("remote_as", expected.get("remote_as"),
                         detail=f"neighbor {peer} reports a different remote AS"),
                     missing_detail=f"neighbor {peer} has no row in the IPv4 unicast summary "
                     f"on {subject.device}; it is either not configured or not activated in "
                     "IPv4 unicast, and this read cannot tell which.")
    rules = {
        PROCESS_PRESENT: (row("local_as", expected.get("local_as"),
                              detail="the device reports a different local AS"),),
        NEIGHBOR_CONFIGURED: (remote,),
        IPV4_UNICAST_ACTIVE: (
            row("present", True,
                detail=f"neighbor {peer} is not present in the IPv4 unicast summary"),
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
    c.ClaimKind(IPV4_UNICAST_ACTIVE, _SUMMARY),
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
    state_reasons = MappingProxyType({
        "replaced": "Under replaced the whole router bgp block is replaced, so unnamed neighbors "
                    "are removed; proving their absence needs the configuration read.",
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
