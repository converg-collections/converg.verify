# SPDX-License-Identifier: GPL-3.0-or-later
"""Intent categories and their evidence contracts. No module or vendor dispatch lives here."""
from __future__ import annotations

from collections.abc import Callable, Mapping
from copy import deepcopy
from dataclasses import dataclass, field
from enum import StrEnum
from types import MappingProxyType
from typing import Any


class Polarity(StrEnum):
    ASSERTED = "asserted"
    ABSENT = "absent"
    DEFAULT = "default"


class Kind(StrEnum):
    SCALAR = "scalar"
    SET = "set"
    PRESENCE = "presence"


class Role(StrEnum):
    KEY = "key"
    CONFIG = "config-echo"
    STATE = "state"
    WITNESS = "witness"
    RELATIONAL = "relational"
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
        return "merged union; replaced assign" if self.kind == Kind.SET else "last expressing writer"


@dataclass(frozen=True)
class Assertion:
    attribute: str
    value: Any
    polarity: Polarity = Polarity.ASSERTED

    def __post_init__(self):
        if isinstance(self.value, (set, list)):
            object.__setattr__(self, "value", frozenset(self.value))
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


@dataclass(frozen=True)
class FactRecord:
    subject: SubjectKey
    fields: tuple[FactField, ...]
    values: Mapping[str, Any]

    def __post_init__(self):
        schema = {f.name: f for f in self.fields}
        if set(self.values) - set(schema):
            raise ValueError("untyped fact field")
        for name, spec in schema.items():
            if name not in self.values and spec.optional:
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
class FamilyRead:
    platform: str
    read_id: str
    cell: Cell
    command: str
    certified: bool
    witness_carrying: bool
    availability_reason: str = "no_certified_age_witness"


@dataclass(frozen=True)
class Health:
    field: str
    expected: Any

    def holds(self, fact: FactRecord):
        return fact.values.get(self.field) == self.expected


@dataclass(frozen=True)
class Witness:
    field: str
    bounds: Callable[[FactRecord, float], tuple[float, float] | None]


@dataclass(frozen=True)
class Admission:
    attribute: str
    field: str
    platform: str
    justification: str
    negative_fixture: str
    human_read: str
    witness: str | None = None
    condition: str | None = None


@dataclass(frozen=True)
class Row:
    subject: SubjectKey
    field: str
    comparator: str
    expected: Any
    polarity: Polarity
    temporal: str
    ceiling: str
    human_read: str
    failure_code: str = "STATE_MISMATCH"
    detail: str = "obligation is false"
    condition: str | None = None
    witness: str | None = None
    missing_detail: str | None = None

    def to_dict(self):
        return {**self.__dict__, "subject": self.subject.to_dict(), "polarity": self.polarity.value}

    @classmethod
    def from_dict(cls, value):
        return cls(**{**value, "subject": SubjectKey.from_dict(value["subject"]),
                      "polarity": Polarity(value["polarity"])})


class ReadUnavailableError(ValueError):
    """A requested platform and cell have no declared read."""


@dataclass(frozen=True)
class Category:
    name: str
    cells: tuple[str, ...]
    attributes: tuple[Attribute, ...]
    fields: tuple[FactField, ...]
    reads: tuple[FamilyRead, ...]
    health: Health
    witness: Witness
    admissions: tuple[Admission, ...]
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

    def read(self, platform, cell):
        try:
            return next(r for r in self.reads if r.platform == platform and r.cell == cell)
        except StopIteration as error:
            raise ReadUnavailableError(
                f"uncertified read cell or platform: {platform}, {cell!r}") from error

    def admission(self, attribute, platform):
        try:
            admission = next(a for a in self.admissions
                             if a.attribute == attribute and a.platform == platform)
            from ansible_collections.converg.verify.plugins.plugin_utils.engine import (
                validate_admission,
            )

            validate_admission(self, admission)
            return admission
        except StopIteration as error:
            raise ValueError(f"unadmitted attribute {attribute} on {platform}") from error


def evidence_ceiling(fields, field_name, *, witness=None, condition=None):
    """Roles bound evidence. A role never grants an unconditioned far-end claim."""
    schema = {f.name: f for f in fields}
    role = schema[field_name].role
    if role == Role.CONFIG:
        return "point"
    if role == Role.STATE:
        if witness is not None and schema[witness].role == Role.WITNESS:
            return "interval"
        return "points"
    if role == Role.RELATIONAL and condition:
        return "point"
    raise ValueError("field role cannot license a claim")


def _freeze(value):
    if isinstance(value, Mapping):
        return MappingProxyType({key: _freeze(child) for key, child in value.items()})
    if isinstance(value, (list, tuple)):
        return tuple(_freeze(child) for child in value)
    return deepcopy(value)
