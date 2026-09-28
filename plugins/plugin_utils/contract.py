# SPDX-License-Identifier: GPL-3.0-or-later
"""Intent categories and their evidence contracts. No module or vendor dispatch lives here."""
from __future__ import annotations

from collections.abc import Callable, Mapping
from copy import deepcopy
from dataclasses import dataclass, field
from enum import StrEnum
from types import MappingProxyType
from typing import Any


@dataclass(frozen=True)
class Platform:
    platform: str
    aliases: tuple[str, ...]
    module_prefix: str
    pack_name: str
    version: str
    read_module: str
    read_only_actions: tuple[str, ...]


@dataclass(frozen=True)
class Binding:
    category: str
    platform: str
    reads: tuple[Read, ...]
    admissions: tuple[Admission, ...]
    adapters: Mapping[str, Any]

    def read(self, cell):
        try:
            return next(r for r in self.reads if r.cell == cell)
        except StopIteration as error:
            raise ReadUnavailableError(
                f"uncertified read cell or platform: {self.platform}, {cell!r}") from error


class Polarity(StrEnum):
    ASSERTED = "asserted"
    ABSENT = "absent"
    DEFAULT = "default"


class Kind(StrEnum):
    SCALAR = "scalar"
    SET = "set"
    PRESENCE = "presence"
    MAP = "map"
    SEQUENCE = "sequence"


class Role(StrEnum):
    KEY = "key"
    CONFIG = "config-echo"
    STATE = "state"
    WITNESS = "witness"
    COUNTER = "counter"


@dataclass(frozen=True)
class StateSemantics:
    named: Polarity
    unnamed_attributes: Polarity | None = None
    unnamed_subjects: Polarity | None = None
    needs_domain_witness: bool = False
    admitted: bool = False


# One resource-state table for every spelling and category. Only merged executes.
STATE_SEMANTICS = MappingProxyType({
    "merged": StateSemantics(Polarity.ASSERTED, admitted=True),
    "replaced": StateSemantics(Polarity.ASSERTED, Polarity.DEFAULT),
    "overridden": StateSemantics(Polarity.ASSERTED, Polarity.DEFAULT, Polarity.ABSENT, True),
    "deleted": StateSemantics(Polarity.ABSENT),
})


@dataclass(frozen=True, order=True)
class Cell:
    dimensions: tuple[tuple[str, str], ...] = ()

    def __post_init__(self):
        dimensions = tuple(sorted(dict(self.dimensions).items()))
        if len(dimensions) != len(self.dimensions):
            raise ValueError("duplicate cell discriminator")
        object.__setattr__(self, "dimensions", dimensions)

    def to_dict(self):
        return dict(self.dimensions)

    @classmethod
    def from_dict(cls, value):
        return cls(tuple(value.items()))


@dataclass(frozen=True, order=True)
class SubjectKey:
    device: str
    cell: Cell
    key: str

    def to_dict(self):
        return {"device": self.device, "cell": self.cell.to_dict(), "key": self.key}

    @classmethod
    def from_dict(cls, value):
        return cls(value["device"], Cell.from_dict(value["cell"]), value["key"])


@dataclass(frozen=True)
class DefaultFill:
    platform: str
    value: Any
    justification: str


@dataclass(frozen=True)
class Attribute:
    name: str
    kind: Kind
    domain: Callable[[Any], bool]
    domain_name: str
    defaults: tuple[DefaultFill, ...] = ()
    # Some existing admissions refuse changes in identity parameters within a transcript.
    reject_conflict: bool = False

    @property
    def composition(self):
        return {Kind.SET: "merged union; replaced assign",
                Kind.MAP: "last expressing writer per key",
                Kind.SEQUENCE: "ordered concatenation"}.get(self.kind, "last expressing writer")


@dataclass(frozen=True)
class Assertion:
    attribute: str
    value: Any
    polarity: Polarity = Polarity.ASSERTED

    def __post_init__(self):
        if isinstance(self.value, set):
            object.__setattr__(self, "value", frozenset(self.value))
        elif isinstance(self.value, list):
            object.__setattr__(self, "value", tuple(self.value))
        object.__setattr__(self, "polarity", Polarity(self.polarity))

    def to_dict(self):
        value = sorted(self.value) if isinstance(self.value, frozenset) else self.value
        return {"attribute": self.attribute, "value": value, "polarity": self.polarity.value}


@dataclass(frozen=True)
class AssertionSet:
    category: str
    subject: SubjectKey
    platform: str
    assertions: tuple[Assertion, ...]
    sources: tuple[int, ...] = ()

    def __post_init__(self):
        object.__setattr__(self, "assertions", tuple(self.assertions))
        object.__setattr__(self, "sources", tuple(self.sources))
        if len({a.attribute for a in self.assertions}) != len(self.assertions):
            raise ValueError("duplicate assertion")

    def get(self, name, default=None):
        return next((a.value for a in self.assertions if a.attribute == name), default)

    @property
    def device(self):
        return self.subject.device

    @property
    def peer(self):
        """Compatibility name used by the existing BGP evidence projection."""
        return self.subject.key

    @property
    def cell(self):
        return self.subject.cell

    def __getattr__(self, name):
        if name.startswith("_"):
            raise AttributeError(name)
        return self.get(name)

    def to_dict(self):
        return {"category": self.category, "subject": self.subject.to_dict(),
                "platform": self.platform, "assertions": [a.to_dict() for a in self.assertions],
                "sources": list(self.sources)}


@dataclass(frozen=True)
class FactField:
    name: str
    role: Role
    domain: Callable[[Any], bool]
    optional: bool = False
    refutes_stability: bool = False

    def __post_init__(self):
        if self.refutes_stability and self.role is not Role.COUNTER:
            raise ValueError("only a counter can declare stability refutation")


@dataclass(frozen=True)
class FactRecord:
    subject: SubjectKey
    fields: tuple[FactField, ...]
    values: Mapping[str, Any]
    unreadable: frozenset[str] = frozenset()

    def __post_init__(self):
        schema = {f.name: f for f in self.fields}
        if set(self.values) - set(schema):
            raise ValueError("untyped fact field")
        for name, spec in schema.items():
            if name not in self.values and (spec.optional or name in self.unreadable
                                            or "*" in self.unreadable):
                continue
            if name not in self.values or not spec.domain(self.values[name]):
                raise ValueError(f"invalid fact field {name}: {self.values.get(name)!r}")
        object.__setattr__(self, "values", _freeze(self.values))

    def field(self, name):
        return next(f for f in self.fields if f.name == name)


@dataclass(frozen=True)
class FamilyFacts:
    records: tuple[FactRecord, ...]
    context: FactRecord | None = None

    def get(self, subject):
        return next((fact for fact in (*self.records, self.context)
                     if fact is not None and fact.subject == subject), None)


@dataclass(frozen=True)
class Unreadable:
    key: str
    fields: frozenset[str] | None
    reason: str
    text: str
    closes: str


@dataclass(frozen=True, eq=False)
class ParseResult(Mapping):
    """A normalized value with parts the parser could place but could not read.

    Mapping access preserves existing callers of normalize. Serialization still
    records only value until the evidence contract admits parts.
    """
    value: Mapping
    unreadable: tuple[Unreadable, ...] = ()

    def __getitem__(self, key):
        return self.value[key]

    def __iter__(self):
        return iter(self.value)

    def __len__(self):
        return len(self.value)


@dataclass(frozen=True)
class Read:
    read_id: str
    cell: Cell
    command: str
    parse: Callable[[str], Mapping | ParseResult]
    certified: bool
    witnesses: tuple[str, ...] = ()
    availability_reason: str = "no_certified_age_witness"
    enumerates: bool = True
    key_domain: Callable[[str], bool] | None = None

    def __post_init__(self):
        from ansible_collections.converg.verify.plugins.plugin_utils.packs.base import PackError

        if getattr(self.parse, "_partial_domain", object()) is self.key_domain:
            return
        parser = getattr(self.parse, "_partial_parser", self.parse)

        def parse(raw):
            result = parser(raw)
            if not isinstance(result, ParseResult):
                result = ParseResult(result)
            if not isinstance(result.value, Mapping):
                raise PackError("parser did not return a mapping")
            for part in result.unreadable:
                if (not isinstance(part.key, str) or not part.key or self.key_domain is None
                        or not self.key_domain(part.key)):
                    raise PackError("unreadable part has no key in the read domain")
            return result

        parse._partial_domain = self.key_domain
        parse._partial_parser = parser
        object.__setattr__(self, "parse", parse)


class _Expectation:
    @classmethod
    def from_dict(cls, value):
        result = expectation_from_dict(value)
        if not isinstance(result, cls):
            raise TypeError("expectation kind differs from requested variant")
        return result


@dataclass(frozen=True)
class Equals(_Expectation):
    value: Any

    def __post_init__(self):
        object.__setattr__(self, "value", _freeze(self.value))

    def to_dict(self):
        return {"kind": "equals", "value": _encode_value(self.value)}


@dataclass(frozen=True)
class OneOf(_Expectation):
    values: frozenset

    def __post_init__(self):
        object.__setattr__(self, "values", frozenset(self.values))

    def to_dict(self):
        return {"kind": "one_of", "values": _sorted_values(self.values)}


@dataclass(frozen=True)
class OrderedEquals(_Expectation):
    items: tuple

    def __post_init__(self):
        object.__setattr__(self, "items", _freeze(tuple(self.items)))

    def to_dict(self):
        return {"kind": "ordered_equals", "items": [_encode_value(v) for v in self.items]}


@dataclass(frozen=True)
class OrderedSubsequence(_Expectation):
    items: tuple

    def __post_init__(self):
        object.__setattr__(self, "items", _freeze(tuple(self.items)))

    def to_dict(self):
        return {"kind": "ordered_subsequence", "items": [_encode_value(v) for v in self.items]}


@dataclass(frozen=True)
class FieldIn:
    field: str
    accepted: frozenset

    def __post_init__(self):
        object.__setattr__(self, "accepted", frozenset(self.accepted))

    def to_dict(self):
        return {"field": self.field, "accepted": _sorted_values(self.accepted)}

    @classmethod
    def from_dict(cls, value):
        return cls(value["field"], frozenset(_decode_value(v) for v in value["accepted"]))


@dataclass(frozen=True)
class Conditional(_Expectation):
    alternatives: tuple[tuple[FieldIn | None, Expectation], ...]

    def __post_init__(self):
        object.__setattr__(self, "alternatives", tuple(tuple(pair) for pair in self.alternatives))

    def to_dict(self):
        return {"kind": "conditional", "alternatives": [
            [condition.to_dict() if condition is not None else None, expected.to_dict()]
            for condition, expected in self.alternatives]}


Expectation = Equals | OneOf | OrderedEquals | OrderedSubsequence | Conditional


class RowStatus(StrEnum):
    PROVEN = "PROVEN"
    REFUTED = "REFUTED"
    UNKNOWN = "UNKNOWN"


ROW_REASONS = frozenset({"value_differs", "subject_missing", "condition_unmet", "field_missing"})
ROW_REASONS |= frozenset({"field_unreadable"})


@dataclass(frozen=True)
class RowOutcome:
    status: RowStatus
    reason: str | None = None
    detail: str | None = None

    def __post_init__(self):
        object.__setattr__(self, "status", RowStatus(self.status))
        allowed = {RowStatus.PROVEN: {None}, RowStatus.REFUTED: {"value_differs", "subject_missing"},
                   RowStatus.UNKNOWN: {"condition_unmet", "field_missing", "field_unreadable"}}
        if self.reason not in allowed[self.status]:
            raise ValueError("reason does not match row status")

    def __bool__(self):
        raise TypeError("inspect RowOutcome.status explicitly")


def expectation_from_dict(value):
    kind = value["kind"]
    if kind == "conditional" and set(value) == {"kind", "alternatives"}:
        return Conditional(tuple((FieldIn.from_dict(condition) if condition is not None else None,
                                  expectation_from_dict(expected))
                                 for condition, expected in value["alternatives"]))
    if kind == "equals" and set(value) == {"kind", "value"}:
        return Equals(_decode_value(value["value"]))
    if kind == "one_of" and set(value) == {"kind", "values"}:
        return OneOf(frozenset(_decode_value(v) for v in value["values"]))
    if kind in {"ordered_equals", "ordered_subsequence"} and set(value) == {"kind", "items"}:
        variant = OrderedEquals if kind == "ordered_equals" else OrderedSubsequence
        return variant(tuple(_decode_value(v) for v in value["items"]))
    raise ValueError("unknown or malformed expectation")


def _sorted_values(values):
    import json

    return sorted((_encode_value(v) for v in values), key=lambda v: json.dumps(v, sort_keys=True))


def _encode_value(value):
    # Tag containers too: an empty set and an empty sequence must survive JSON distinctly.
    if isinstance(value, Mapping):
        return {"container": "map", "items": {k: _encode_value(v) for k, v in value.items()}}
    if isinstance(value, (tuple, frozenset)):
        return {"container": "set" if isinstance(value, frozenset) else "sequence",
                "items": _sorted_values(value) if isinstance(value, frozenset)
                else [_encode_value(v) for v in value]}
    if value is None or type(value) in {str, bool, int, float}:
        return value
    raise ValueError("expectation value is not sealable")


def _decode_value(value):
    if not isinstance(value, dict):
        return value
    if set(value) != {"container", "items"}:
        raise ValueError("malformed expectation container")
    if value["container"] == "map":
        return {k: _decode_value(v) for k, v in value["items"].items()}
    if value["container"] in {"set", "sequence"}:
        items = (_decode_value(v) for v in value["items"])
        return frozenset(items) if value["container"] == "set" else tuple(items)
    raise ValueError("unknown expectation container")


@dataclass(frozen=True)
class Health:
    field: str
    expected: Expectation

    def holds(self, fact: FactRecord):
        from ansible_collections.converg.verify.plugins.plugin_utils.engine import (
            evaluate_expectation,
        )

        return self.field in fact.values and evaluate_expectation(
            self.expected, fact.values[self.field], fact).status is RowStatus.PROVEN


@dataclass(frozen=True)
class Witness:
    field: str
    bounds: Callable[[FactRecord, float], tuple[float, float] | None]


@dataclass(frozen=True)
class Admission:
    attribute: str
    field: str
    justification: str
    negative_fixture: str
    human_read: str
    witness: str | None = None


@dataclass(frozen=True)
class Row:
    subject: SubjectKey
    field: str
    expected: Expectation
    polarity: Polarity
    temporal: str
    ceiling: str
    human_read: str
    failure_code: str = "STATE_MISMATCH"
    detail: str = "obligation is false"
    witness: str | None = None
    missing_detail: str | None = None
    missing_code: str = "STATE_MISMATCH"

    def to_dict(self):
        result = {**self.__dict__, "subject": self.subject.to_dict(), "polarity": self.polarity.value,
                  "expected": self.expected.to_dict()}
        # An omitted wire code inherits failure_code, as rows did before absence was separate.
        if self.missing_code == self.failure_code:
            result.pop("missing_code")
        return result

    @classmethod
    def from_dict(cls, value):
        return cls(**{**value, "subject": SubjectKey.from_dict(value["subject"]),
                      "polarity": Polarity(value["polarity"]),
                      "expected": expectation_from_dict(value["expected"]),
                      "missing_code": value.get("missing_code", value.get("failure_code", "STATE_MISMATCH"))})


class ReadUnavailableError(ValueError):
    """A requested platform and cell have no declared read."""


@dataclass(frozen=True)
class Category:
    name: str
    cells: tuple[str, ...]
    attributes: tuple[Attribute, ...]
    fields: tuple[FactField, ...]
    health: Health
    witness: Witness
    omega: Callable
    decode: Callable
    creatable: bool = False
    temporal_kinds: frozenset[str] = frozenset()
    rows: Callable | None = None
    describe: Callable[[Cell], str] | None = None
    preservation: Callable[[Cell, int | None], str] | None = None
    # How far each attribute's evidence reaches, in the category's own words.
    ceiling_notes: Mapping[str, str] = field(default_factory=dict)
    # Category-specific diagnostics are data; the preservation decision is generic.
    vocabulary: Mapping[str, str] = field(default_factory=dict)

    def describe_domain(self, cell: Cell) -> str:
        if self.describe is None:
            raise ValueError(f"category {self.name!r} has no intent domain description")
        description = self.describe(cell)
        if not isinstance(description, str) or not description.strip():
            raise ValueError(f"category {self.name!r} has an invalid intent domain description")
        return description

    def describe_preservation(self, cell: Cell, count: int | None = None) -> str:
        if self.preservation is None:
            raise ValueError(f"category {self.name!r} has no preservation scope description")
        description = self.preservation(cell, count)
        if not isinstance(description, str) or not description.strip():
            raise ValueError(f"category {self.name!r} has an invalid preservation scope description")
        return description

    def attribute(self, name):
        try:
            return next(a for a in self.attributes if a.name == name)
        except StopIteration as error:
            raise ValueError(f"unadmitted attribute {name}") from error


def evidence_ceiling(fields, field_name, *, witness=None):
    """Roles bound evidence. A role never grants an unconditioned far-end claim."""
    schema = {f.name: f for f in fields}
    role = schema[field_name].role
    if role in {Role.CONFIG, Role.COUNTER}:
        return "point"
    if role == Role.STATE:
        if witness is not None and schema[witness].role == Role.WITNESS:
            return "interval"
        return "points"
    raise ValueError("field role cannot license a claim")


def _freeze(value):
    if isinstance(value, Mapping):
        return MappingProxyType({key: _freeze(child) for key, child in value.items()})
    if isinstance(value, (list, tuple)):
        return tuple(_freeze(child) for child in value)
    return deepcopy(value)
