# SPDX-License-Identifier: GPL-3.0-or-later
"""BGP adapters, declarations, certified facts, and obligation derivation."""

from __future__ import annotations

import hashlib
from typing import Any

from ansible_collections.converg.verify.plugins.plugin_utils import engine
from ansible_collections.converg.verify.plugins.plugin_utils.adapting import (
    SUPPORTED_STATES,
    AdapterFieldError,
    _argspec_alias_paths,
    _set_key_paths,
)
from ansible_collections.converg.verify.plugins.plugin_utils.contract import SubjectKey
from ansible_collections.converg.verify.plugins.plugin_utils.obligations import (
    ObligationDerivationError,
    ObligationIdCollision,
)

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
REQUIRED_CONSECUTIVE_SAMPLES = 3

# For a merged neighbor, silence about shutdown means the neighbor must come up.
# Derivation is the boundary where preserved tri-state intent becomes a concrete claim.
_SESSION_KIND_BY_ENABLED = {
    None: SESSION_ESTABLISHED,
    True: SESSION_ESTABLISHED,
    False: SESSION_ADMIN_DOWN,
}


def _identifier(device: str, kind: str, peer: str) -> str:
    encoded = b"".join(
        len(part.encode()).to_bytes(8, "big") + part.encode()
        for part in (device, repr(CELL.dimensions), kind, peer)
    )
    digest = hashlib.sha256(encoded).hexdigest()
    return digest[:16]


def _make(
    device: str,
    kind: str,
    peer: str,
    expected: dict,
    *,
    required_samples: int | None = None,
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
        obligation_id=_identifier(device, kind, peer),
        device=device,
        kind=kind,
        peer=peer,
        expected=expected,
        required_samples=required_samples,
        cell=CELL,
        category=CATEGORY.name,
    )
    return replace(item, rows=rows_for(item)) if kind not in {NEIGHBOR_ABSENT, SESSION_NOT_ESTABLISHED} else item


def omega(intents, identifier=None):
    """Derive every summary-answerable obligation implied by the intent."""
    derived = []
    by_id = {}
    local_as_by_device: dict[str, int] = {}

    for intent in intents:
        if intent.cell != CELL:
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

    process_devices: set[str] = set()
    for intent in intents:
        if intent.present is False:
            # Merged-only adapters always set present=True, so removal cannot reach here.
            # The current address-family summary cannot distinguish an absent neighbor
            # from a configured neighbor that is not activated in that address family.
            # This branch must gain a stronger read before deleted intent is supported.
            add(_make(intent.device, NEIGHBOR_ABSENT, intent.peer, {}))
            add(
                _make(
                    intent.device,
                    SESSION_NOT_ESTABLISHED,
                    intent.peer,
                    {},
                    required_samples=REQUIRED_CONSECUTIVE_SAMPLES,
                )
            )
            continue

        if intent.device not in process_devices:
            add(
                _make(
                    intent.device,
                    PROCESS_PRESENT,
                    "",
                    {"local_as": local_as_by_device[intent.device]},
                )
            )
            process_devices.add(intent.device)
        add(
            _make(
                intent.device,
                NEIGHBOR_CONFIGURED,
                intent.peer,
                {"remote_as": intent.remote_as},
            )
        )
        if intent.ipv4_unicast:
            add(_make(intent.device, IPV4_UNICAST_ACTIVE, intent.peer, {}))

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
                required_samples=REQUIRED_CONSECUTIVE_SAMPLES,
            )
        )

    return derived


def for_device(items, device):
    """Select obligations for one device without changing their order."""
    return [item for item in items if item.device == device]


from collections.abc import Mapping

from ansible_collections.converg.verify.plugins.plugin_utils import contract as c
from ansible_collections.converg.verify.plugins.plugin_utils.addresses import is_canonical_ipv4
from ansible_collections.converg.verify.plugins.plugin_utils.age import CLOCK_SKEW_BOUND_SECONDS
from ansible_collections.converg.verify.plugins.plugin_utils.timing import finite_nonnegative

CELL = c.Cell((("vrf", "default"), ("afi", "ipv4"), ("safi", "unicast")))
IOS = "cisco.ios.ios"
EOS = "arista.eos.eos"


def _asn(value):
    return type(value) is int and 0 <= value <= (1 << 32) - 1


def _boolean(value):
    return type(value) is bool


FIELDS = (
    c.FactField("key", c.Role.KEY, lambda v: isinstance(v, str)),
    c.FactField("local_as", c.Role.CONFIG, lambda v: v is None or _asn(v)),
    c.FactField("remote_as", c.Role.CONFIG, _asn, optional=True),
    c.FactField("present", c.Role.CONFIG, _boolean),
    c.FactField("state", c.Role.STATE, lambda v: v in {"Established", "Idle", "Idle (Admin)"}, True),
    c.FactField("prefixes", c.Role.COUNTER, lambda v: v is None or type(v) is int, True),
    c.FactField("age", c.Role.WITNESS, lambda v: v is None or isinstance(v, Mapping), True),
)


def decode(device, value, cell=CELL):
    if not isinstance(value, Mapping) or not isinstance(value.get("neighbors"), Mapping):
        raise TypeError("the normalized observation has no neighbors mapping")
    if cell != CELL:
        raise ValueError("BGP read does not cover the requested cell")
    records = []
    for peer, neighbor in value["neighbors"].items():
        if not is_canonical_ipv4(peer) or not isinstance(neighbor, Mapping):
            raise ValueError("invalid normalized neighbor key or record")
        state, prefixes = neighbor.get("state"), neighbor.get("prefixes")
        if state not in {"Established", "Idle", "Idle (Admin)"}:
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


def witness_bounds(fact, skew):
    neighbor = fact.values
    state = neighbor.get("state")
    if state not in {"Established", "Idle", "Idle (Admin)"}:
        return None
    age = neighbor.get("age")
    if not isinstance(age, Mapping) or age.get("certified") is not True:
        return None
    semantics = "established_duration" if state == "Established" else "since_last_established"
    if age.get("semantics") != semantics:
        return None
    if (age.get("basis") != "ios_duration" or type(age.get("granularity_seconds")) is not int
            or age["granularity_seconds"] != 1):
        return None
    seconds = age.get("seconds")
    if not finite_nonnegative(seconds) or not 0 <= seconds < 86400:
        return None
    if not finite_nonnegative(skew) or skew < CLOCK_SKEW_BOUND_SECONDS:
        return None
    margin = age["granularity_seconds"] + 2 * skew
    return seconds - margin, seconds + margin


READS = (
    c.FamilyRead(IOS, "bgp_summary", CELL, "show bgp ipv4 unicast summary", True, True),
    c.FamilyRead(EOS, "bgp_summary", CELL, "show ip bgp summary vrf default | json", True, False,
                 "uncertified_clock_basis"),
)
ATTRIBUTES = (
    c.Attribute("local_as", c.Kind.SCALAR, _asn, "32 bit AS", reject_conflict=True),
    c.Attribute("remote_as", c.Kind.SCALAR, _asn, "32 bit AS", reject_conflict=True),
    c.Attribute("present", c.Kind.PRESENCE, _boolean, "boolean"),
    c.Attribute("enabled", c.Kind.SCALAR, _boolean, "boolean"),
    c.Attribute("ipv4_unicast", c.Kind.SCALAR, _boolean, "boolean"),
)
# These are preconditions for interpreting the summary, never sources of intent.
SUMMARY_PRECONDITIONS = {
    IOS: "S-ios-ipv4-default: bgp default ipv4-unicast is on",
    EOS: "S-eos-ipv4-scope: existing merged BGP IPv4 verification scope",
}
ADMISSIONS = tuple(
    c.Admission(attribute, field, read.platform,
                justification + "; " + SUMMARY_PRECONDITIONS[read.platform],
                f"tests/unit/fixtures/{vendor}_bgp_summary_{negative}.{extension}",
                f"{read.command} / {human}", witness)
    for read, vendor, extension in ((READS[0], "ios", "txt"), (READS[1], "eos", "json"))
    for attribute, field, justification, negative, human, witness in (
        ("local_as", "local_as", "S-reader-local-as", "established", "local AS", None),
        ("remote_as", "remote_as", "S-reader-remote-as", "established", "peer AS", None),
        ("present", "present", "S-cell-membership", "no_neighbors", "neighbor row", None),
        ("ipv4_unicast", "present", "S-cell-membership", "no_neighbors", "neighbor row", None),
        ("enabled", "state", "S-reader-state; S-timer; S-reset; S-grain; S-clock; S-snapshot",
         "idle", "State/PfxRcd" if vendor == "ios" else "peerState",
         "age" if read.witness_carrying else None),
    )
)


def rows_for(obligation):
    """The conjuncts of each legacy obligation group, with explicit evidence ceilings."""
    subject = obligation.subject
    expected = obligation.expected
    peer = subject.key
    command = "show bgp ipv4 unicast summary / show ip bgp summary vrf default | json"

    def row(field, value, *, code="STATE_MISMATCH", detail="obligation is false",
            temporal="point", witness=None):
        return c.Row(subject, field, "eq", value, c.Polarity.ASSERTED, temporal,
                     c.evidence_ceiling(FIELDS, field, witness=witness), f"{command} / {field}",
                     code, detail, witness=witness)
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
        if item.field in {"local_as", "remote_as"} and not _asn(item.expected):
            raise ValueError(f"obligation {obligation.obligation_id} has no valid {item.field} expectation")
    return result


def describe(cell):
    dims = dict(cell.dimensions)
    return f"transcript intent in {dims['afi']} {dims['safi']} ({dims['vrf']} vrf)"


def describe_preservation(cell, count=None):
    from ansible_collections.converg.verify.plugins.plugin_utils.evidence_text import counted

    subjects = "sessions" if count is None else counted(count, "session")
    return f"{subjects} present at read outside {describe(cell)}"


CATEGORY = c.Category("bgp", ("vrf", "afi", "safi"), ATTRIBUTES, FIELDS, READS,
                      c.Health("state", "Established"), c.Witness("age", witness_bounds),
                      ADMISSIONS, omega, decode, creatable=True, rows=rows_for,
                      ceiling_notes={"enabled": " (Established); points "
                                     "(administrative shutdown)"}, describe=describe,
                      preservation=describe_preservation,
                      vocabulary={SESSION_ADMIN_DOWN: "administrative shutdown evidence is missing; "
                                  "cannot distinguish shutdown from connection failure"})


MAX_AS_NUMBER = (1 << 32) - 1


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

    def __init__(
        self,
        action: str,
        neighbor_key: str,
        shutdown_is_dict: bool,
        argspec_module: str,
        argspec_class: str,
    ) -> None:
        self.action = action
        self.platform = "cisco.ios.ios" if action.startswith("cisco.ios.") else "arista.eos.eos"
        self.category = CATEGORY
        self.neighbor_key = neighbor_key
        self.shutdown_is_dict = shutdown_is_dict
        self.argspec_module = argspec_module
        self.argspec_class = argspec_class

    @property
    def claimed_fields(self) -> tuple[str, ...]:
        prefix = f"config.{self.neighbor_key}[]"
        shutdown = f"{prefix}.shutdown.set" if self.shutdown_is_dict else f"{prefix}.shutdown"
        return (
            "config.as_number",
            f"{prefix}.neighbor_address",
            f"{prefix}.remote_as",
            shutdown,
            "state",
        )

    def extract(self, args: dict[str, Any]) -> dict[str, Any]:
        """Project claimed values and retain all set leaves as value-free paths."""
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

        ignored = _argspec_alias_paths(self.argspec_module, self.argspec_class)
        return {
            "as_number": config.get("as_number"),
            "state": args.get("state"),
            "neighbors": neighbors,
            "shape": tuple(sorted(_set_key_paths(args, ignored_paths=ignored))),
            "leaf_paths": tuple(sorted(_set_key_paths(args, ignored_paths=ignored, indexed=True))),
        }

    def supports(self, fields: dict[str, Any]) -> bool:
        shape = fields.get("shape")
        if not isinstance(shape, (list, tuple, set, frozenset)):
            return False
        return (
            fields.get("state") in SUPPORTED_STATES
            and not self.invalid_fields(fields)
        )

    def invalid_fields(self, fields: dict[str, Any]) -> tuple[str, ...]:
        """Name fields whose present values cannot become intent."""
        invalid: list[str] = []
        try:
            _as_int(fields.get("as_number"), "config.as_number")
        except AdapterFieldError as error:
            invalid.append(error.field)

        neighbors = fields.get("neighbors")
        if not isinstance(neighbors, (list, tuple)):
            return ("config.neighbors",)
        for index, neighbor in enumerate(neighbors):
            prefix = f"config.{self.neighbor_key}[{index}]"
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
            if not is_canonical_ipv4(peer):
                invalid.append(f"{prefix}.neighbor_address")
            try:
                _as_int(neighbor.get("remote_as"), f"{prefix}.remote_as")
            except AdapterFieldError as error:
                invalid.append(error.field)
        return tuple(invalid)

    def subject_keys(self, device, fields):
        """Name transcript subjects even when a different leaf makes the task unsupported."""
        return tuple(SubjectKey(device, CELL, neighbor["neighbor_address"])
                     for neighbor in fields.get("neighbors", ())
                     if isinstance(neighbor, dict)
                     and is_canonical_ipv4(neighbor.get("neighbor_address")))

    def to_assertions(self, device, fields):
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
                    self.category,
                    SubjectKey(device, CELL, neighbor["neighbor_address"]), self.platform,
                    values, fields["state"],
                )
            )
        return produced

    def to_intent(self, device, fields):
        return self.to_assertions(device, fields)


ADAPTERS: dict[str, BgpGlobalAdapter] = {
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
