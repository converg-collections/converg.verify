# SPDX-License-Identifier: GPL-3.0-or-later
"""Intent categories and their evidence contracts. No module or vendor dispatch lives here."""
from __future__ import annotations

import json
import re
from collections.abc import Callable, Mapping
from copy import deepcopy
from dataclasses import dataclass, field
from enum import StrEnum
from string import Formatter
from types import MappingProxyType
from typing import Any

READ_PARAMETER_TOKEN = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:/-]{0,63}", re.ASCII)
"""Keep every read parameter a single ASCII command token before its domain can admit it."""


@dataclass(frozen=True)
class Platform:
    platform: str
    aliases: tuple[str, ...]
    module_prefix: str
    pack_name: str
    version: str
    read_module: str
    read_only_actions: tuple[str, ...]
    shared_reads: tuple[Read, ...] = ()
    transport: str = "cliconf"

    def __post_init__(self):
        if self.transport not in ("cliconf", "kubernetes"):
            raise ValueError("unsupported platform transport")


@dataclass(frozen=True)
class Binding:
    category: str
    platform: str
    reads: tuple[Read, ...]
    admissions: tuple[Admission, ...]
    adapters: Mapping[str, Any]
    witnesses: tuple[WitnessSource, ...] = ()
    kind_reads: Mapping[str, tuple[str, ...]] = field(default_factory=lambda: MappingProxyType({}))
    # Required proof fields are independent of a stored obligation's expectations.
    # Empty by default; bindings opt in without changing other categories' contracts.
    kind_fields: Mapping[str, tuple[str, ...]] = field(default_factory=lambda: MappingProxyType({}))

    def read(self, read_id, cell):
        """Return this binding's declaration of one read in one cell."""
        try:
            return next(r for r in sorted(self.reads, key=lambda r: bool(r.parameters))
                        if r.read_id == read_id and r.matches(cell))
        except StopIteration as error:
            raise ReadUnavailableError(
                f"uncertified read cell or platform: {self.platform}, {cell!r}") from error

    def covers(self, cell):
        """Whether this binding declares any read for the cell."""
        return any(r.matches(cell) for r in self.reads)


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
    admitted_kinds: frozenset[Kind] = frozenset()


# One resource-state table for every spelling and category. merged and replaced execute
# for every attribute kind; each adapter still declares which of them it supports.
# Adapters opt in independently to deletion and unnamed-subject semantics.
STATE_SEMANTICS = MappingProxyType({
    "merged": StateSemantics(Polarity.ASSERTED, admitted_kinds=frozenset(Kind)),
    "replaced": StateSemantics(Polarity.ASSERTED, Polarity.DEFAULT, admitted_kinds=frozenset(Kind)),
    "overridden": StateSemantics(Polarity.ASSERTED, Polarity.DEFAULT, Polarity.ABSENT, True, frozenset(Kind)),
    "deleted": StateSemantics(Polarity.ABSENT, admitted_kinds=frozenset(Kind)),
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
                Kind.MAP: "merged last expressing writer per key; replaced assign",
                Kind.SEQUENCE: "merged ordered concatenation; replaced assign"}.get(
                    self.kind, "last expressing writer")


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
    # The resource state the expression used. A composed set is replaced once any
    # replaced expression reached its subject, so unnamed attributes take defaults.
    state: str = "merged"
    # The attributes a replaced expression resets when it leaves them unnamed. None
    # means every unnamed attribute; a module that writes a narrower slice names it.
    resets: frozenset[str] | None = None
    # Cell dimensions that bound a rewritten block. An empty tuple reaches every
    # cell on the device; None means that the expression rewrote no block.
    block: tuple[str, ...] | None = None

    def __post_init__(self):
        object.__setattr__(self, "assertions", tuple(self.assertions))
        object.__setattr__(self, "sources", tuple(self.sources))
        if self.resets is not None:
            object.__setattr__(self, "resets", frozenset(self.resets))
        if self.block is not None:
            object.__setattr__(self, "block", tuple(self.block))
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
        result = {"category": self.category, "subject": self.subject.to_dict(),
                  "platform": self.platform, "assertions": [a.to_dict() for a in self.assertions],
                  "sources": list(self.sources)}
        # merged is the implicit state, so plans sealed before replaced existed are unchanged.
        if self.state != "merged":
            result["state"] = self.state
        # Every unnamed attribute is the implicit reset, so earlier plans are unchanged.
        if self.resets is not None:
            result["resets"] = sorted(self.resets)
        if self.block is not None:
            result["block"] = list(self.block)
        return result

    @classmethod
    def from_dict(cls, value, category):
        """Read back the stored form that ``to_dict`` writes into a sealed plan.

        The stored form is JSON, so it keeps no Python value types. A default assertion whose
        stored value is the JSON form of the attribute's declared default for the platform, with
        the same JSON types, is read back as that declared default. Seal also stores default
        assertions whose value no default declares, such as an empty address list on a platform
        that declares none; those read back like any other value. Any other value of a set
        attribute is read back as a set, and a list as a tuple.
        """
        if not isinstance(value, Mapping):
            raise TypeError("a stored intent must be an object")
        if set(value) - {"category", "subject", "platform", "assertions", "sources", "state", "resets", "block"}:
            raise ValueError("a stored intent has unknown fields")
        assertions = []
        for item in value["assertions"]:
            if not isinstance(item, Mapping) or set(item) != {"attribute", "value", "polarity"}:
                raise ValueError("a stored assertion must name an attribute, a value and a polarity")
            spec = category.attribute(item["attribute"])
            stored = item["value"]
            default = next((rule.value for rule in spec.defaults if rule.platform == value["platform"]
                            and values_equal(_stored_value(rule.value), stored)), None)
            if Polarity(item["polarity"]) is Polarity.DEFAULT and default is not None:
                stored = default
            elif spec.kind is Kind.SET and isinstance(stored, list):
                stored = frozenset(stored)
            assertions.append(Assertion(item["attribute"], stored, item["polarity"]))
        return cls(value["category"], SubjectKey.from_dict(value["subject"]), value["platform"], tuple(assertions),
                   tuple(value["sources"]), value.get("state", "merged"), value.get("resets"), value.get("block"))


def _stored_value(value):
    """The JSON form ``Assertion.to_dict`` gives a value once a plan is written."""
    return json.loads(json.dumps(Assertion("value", value).to_dict()["value"]))


def values_equal(actual, expected):
    """Compare sealed values recursively without Python's bool/int coercion."""
    if type(actual) is not type(expected):
        return False
    if actual is None or type(actual) in (str, int, bool, float):
        return actual == expected
    if isinstance(actual, Mapping):
        # pylint: disable-next=unidiomatic-typecheck
        if type(actual) is dict and all(type(key) is str for key in actual) and all(type(key) is str for key in expected):
            return actual.keys() == expected.keys() and all(values_equal(value, expected[key])
                                                            for key, value in actual.items())
        return len(actual) == len(expected) and all(
            any(values_equal(key, other) and values_equal(value, expected[other]) for other in expected)
            for key, value in actual.items())
    if isinstance(actual, (tuple, list)):
        return len(actual) == len(expected) and all(values_equal(a, b) for a, b in zip(actual, expected))
    if isinstance(actual, (set, frozenset)):
        return len(actual) == len(expected) and all(any(values_equal(a, b) for b in expected) for a in actual)
    return actual == expected


def _value_in(values):
    def member(value):
        # Type-strict, as Equals and OneOf are: True is not the declared value 1.
        return any(values_equal(value, item) for item in values)
    member.values = values
    return member


@dataclass(frozen=True)
class FactField:
    name: str
    role: Role
    domain: Callable[[Any], bool] | None = None
    optional: bool = False
    refutes_stability: bool = False
    # The canonical vocabulary. When given, the domain is derived from it: one source.
    values: frozenset | None = None
    # For a field no declared read carries yet: the pass or read that will supply it.
    lands_in: str | None = None

    def __post_init__(self):
        if self.refutes_stability and self.role is not Role.COUNTER:
            raise ValueError("only a counter can declare stability refutation")
        if self.values is not None:
            values = frozenset(self.values)
            if self.domain is not None and getattr(self.domain, "values", None) != values:
                raise ValueError(f"fact field {self.name} declares values and a domain; declare one")
            object.__setattr__(self, "values", values)
            object.__setattr__(self, "domain", _value_in(values))
        if self.domain is None:
            raise ValueError(f"fact field {self.name} has no domain or values")
        if self.lands_in is not None and (not isinstance(self.lands_in, str) or not self.lands_in.strip()):
            raise ValueError(f"fact field {self.name} has an empty lands_in text")


UNREADABLE_REASONS = frozenset({
    "field_unreadable", "unmodelled_kind", "unknown_word", "unplaceable_line",
    "uncertified_name", "cell_not_readable", "session_state", "sources_disagree", "selection_ambiguous", "slot_disagreement",
    "reference_unavailable",
})


@dataclass(frozen=True)
class FactRecord:
    subject: SubjectKey
    fields: tuple[FactField, ...]
    values: Mapping[str, Any]
    unreadable: frozenset[str] = frozenset()
    unreadable_reasons: Mapping[str, str] = field(default_factory=dict)
    # A sentence a person can act on, for an unreadable field whose cause the decoder
    # knows only by joining reads, so no single parser part can carry it.
    unreadable_text: Mapping[str, str] = field(default_factory=dict)
    # Unreadable fields whose inputs are fixed configuration: no later read can change them.
    terminal: frozenset[str] = frozenset()

    def __post_init__(self):
        if set(self.unreadable_reasons) - self.unreadable:
            raise ValueError("reason key must be unreadable")
        if not set(self.terminal) <= set(self.unreadable):
            raise ValueError("a terminal field must be unreadable")
        object.__setattr__(self, "terminal", frozenset(self.terminal))
        if any(not isinstance(reason, str) or reason not in UNREADABLE_REASONS for reason in self.unreadable_reasons.values()):
            raise ValueError("unknown unreadable reason")
        if set(self.unreadable_text) - set(self.unreadable_reasons):
            raise ValueError("unreadable text needs a reason for the same field")
        if any(not isinstance(text, str) or not text for text in self.unreadable_text.values()):
            raise ValueError("unreadable text must be a sentence")
        object.__setattr__(self, "unreadable_reasons", _freeze(self.unreadable_reasons))
        object.__setattr__(self, "unreadable_text", _freeze(self.unreadable_text))
        schema = {f.name: f for f in self.fields}
        if set(self.values) - set(schema):
            raise ValueError("untyped fact field")
        for name, spec in schema.items():
            if name not in self.values and (spec.optional or name in self.unreadable
                                            or "*" in self.unreadable):
                continue
            if name not in self.values or not spec.domain(self.values[name]):
                raise ValueError(f"invalid fact field {name}: (type {type(self.values.get(name)).__name__})")
        object.__setattr__(self, "values", _freeze(self.values))

    def reason_for(self, field):
        return self.unreadable_reasons.get(field, self.unreadable_reasons.get("*", "field_unreadable"))

    def text_for(self, field):
        return self.unreadable_text.get(field, self.unreadable_text.get("*", ""))

    def field(self, name):
        return next(f for f in self.fields if f.name == name)


@dataclass(frozen=True)
class FamilyFacts:
    records: tuple[FactRecord, ...]
    context: FactRecord | None = None
    enumerated: bool = True

    def __post_init__(self):
        object.__setattr__(self, "records", tuple(self.records))
        subjects = set()
        for fact in (*self.records, self.context):
            if fact is None:
                continue
            if fact.subject in subjects:
                raise ValueError(f"duplicate subject {fact.subject.key}")
            subjects.add(fact.subject)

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
    # The parser's own explanation of this part, printed only when present.
    detail: str = ""


@dataclass(frozen=True, eq=False)
class ParseResult(Mapping):
    """A normalized value with parts the parser could place but could not read.

    Mapping access preserves existing callers of normalize.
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
    # Whether the command lists every subject of its cell, so a missing subject is evidence of
    # absence. Every read declares it: a lookup that defaulted to True would prove a removal.
    enumerates: bool = field(kw_only=True)
    key_domain: Callable[[str], bool] | None = None
    schema: Callable[[Any], None] | None = None
    unreadable_reasons: frozenset[str] | None = None
    part_text_limit: int = 200
    parameters: tuple[str, ...] = ()
    domains: Mapping[str, Callable[[str], bool]] = field(default_factory=dict)
    # Sources name a cell dimension, "key", "attribute:<name>" from composed intent, or
    # "derived:<field>" from another device's observed facts (resolved at observe).
    sources: Mapping[str, str] = field(default_factory=dict)

    @property
    def derived(self) -> Mapping[str, str]:
        """Each parameter resolved from an observed fact field, by the field it reads."""
        return MappingProxyType({name: self.sources[name].partition(":")[2] for name in self.parameters
                                 if self.sources.get(name, name).startswith("derived:")})

    def matches(self, cell):
        requested = cell.to_dict()
        if set(requested) != set(self.cell.to_dict()):
            return False
        for dimension, value in self.cell.dimensions:
            if value.startswith("{") and value.endswith("}"):
                name = value[1:-1]
                if not self.domains[name](requested[dimension]):
                    return False
            elif value != requested[dimension]:
                return False
        return True

    def arguments(self, subject, intent=None):
        values = subject.cell.to_dict()
        parameters = {}
        if self.derived:
            raise ValueError("derived read parameters are resolved from observed facts, not sealed intent")
        for name in self.parameters:
            source = self.sources.get(name, name)
            if source == "key":
                parameters[name] = subject.key
            elif source.startswith("attribute:"):
                if intent is None or intent.subject != subject:
                    raise ValueError("read parameter has no matching sealed intent")
                parameters[name] = intent.get(source.partition(":")[2])
            else:
                parameters[name] = values[source]
        self.validate_parameters(parameters, subject.cell)
        return parameters

    def validate_parameters(self, parameters, cell):
        if set(parameters) != set(self.parameters):
            raise ValueError("read parameters differ from declaration")
        if any(not isinstance(value, str) or READ_PARAMETER_TOKEN.fullmatch(value) is None
               for value in parameters.values()):
            raise ValueError("read parameter is outside its declared domain")
        if any(not self.domains[name](parameters[name])
               for name in self.parameters):
            raise ValueError("read parameter is outside its declared domain")
        if not self.matches(cell):
            raise ValueError("read cell differs from declaration")
        for name in self.parameters:
            value = parameters[name]
            source = self.sources.get(name, name)
            if (source != "key" and not source.startswith(("attribute:", "derived:"))
                    and cell.to_dict().get(source) != value):
                raise ValueError("read parameter differs from sealed cell")

    def command_for(self, parameters, cell):
        self.validate_parameters(parameters, cell)
        return self.command.format(**parameters)

    def __post_init__(self):
        from ansible_collections.converg.verify.plugins.plugin_utils.packs.base import PackError

        if not isinstance(self.enumerates, bool):
            raise TypeError(f"read {self.read_id!r} must declare whether it enumerates its cell")
        names = set(self.parameters)
        if (len(names) != len(self.parameters) or names != set(self.domains)
                or not all(name.isidentifier() and callable(self.domains[name]) for name in names)):
            raise ValueError("every read parameter needs a named value domain")
        fields = set()
        for _literal, name, spec, conversion in Formatter().parse(self.command):
            if name is not None:
                if name not in names or spec or conversion:
                    raise ValueError("read command has an undeclared or formatted parameter")
                fields.add(name)
        if not fields <= names or not set(self.sources) <= names:
            raise ValueError("read command parameters differ from declaration")
        dimensions = self.cell.to_dict()
        for name in names:
            source = self.sources.get(name, name)
            if not isinstance(source, str) or (source.startswith(("attribute:", "derived:"))
                                               and not source.partition(":")[2].isidentifier()):
                raise ValueError("read parameter has an invalid intent source")
            if source != "key" and not source.startswith(("attribute:", "derived:")) and source not in dimensions:
                raise ValueError("read parameter has no sealed intent source")
        derived = {name for name in names if self.sources.get(name, name).startswith("derived:")}
        if derived and any(self.sources.get(name, name) == "key" or self.sources.get(name, name).startswith("attribute:")
                           for name in names - derived):
            raise ValueError("a derived read takes its other parameters from its cell")
        for dimension, value in dimensions.items():
            if "{" in value or "}" in value:
                name = value[1:-1]
                if value != "{" + name + "}" or name not in names or self.sources.get(name, name) != dimension:
                    raise ValueError("cell placeholder has no matching parameter source")
        object.__setattr__(self, "domains", MappingProxyType(dict(self.domains)))
        object.__setattr__(self, "sources", MappingProxyType(dict(self.sources)))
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
                if part.key == "" and part.fields is None:
                    continue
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
class AtLeast(_Expectation):
    """An integer observation must reach the stated lower bound."""

    value: int

    def __post_init__(self):
        if type(self.value) is not int:  # pylint: disable=unidiomatic-typecheck
            raise ValueError("an integer lower bound is required")

    def to_dict(self):
        return {"kind": "at_least", "value": self.value}


@dataclass(frozen=True)
class OneOf(_Expectation):
    values: frozenset

    def __post_init__(self):
        object.__setattr__(self, "values", frozenset(self.values))

    def to_dict(self):
        return {"kind": "one_of", "values": _sorted_values(self.values)}


@dataclass(frozen=True)
class SubsetOf(_Expectation):
    items: tuple

    def __post_init__(self):
        object.__setattr__(self, "items", _freeze(tuple(self.items)))

    def to_dict(self):
        return {"kind": "subset_of", "items": [_encode_value(v) for v in self.items]}


@dataclass(frozen=True)
class OrderedEquals(_Expectation):
    items: tuple

    def __post_init__(self):
        object.__setattr__(self, "items", _freeze(tuple(self.items)))

    def to_dict(self):
        return {"kind": "ordered_equals", "items": [_encode_value(v) for v in self.items]}


@dataclass(frozen=True)
class OrderedSubsequence(_Expectation):
    """Expressed items appear on the device in order, possibly among unexpressed entries.

    With ``partial`` each item is a mapping and matches an observed entry when every
    key the item carries equals the observed value; the entry may hold more keys.
    """
    items: tuple
    partial: bool = False

    def __post_init__(self):
        object.__setattr__(self, "items", _freeze(tuple(self.items)))
        if not isinstance(self.partial, bool):
            raise TypeError("partial must be a boolean")
        if self.partial and not all(isinstance(item, Mapping) for item in self.items):
            raise ValueError("partial items must be mappings")

    def to_dict(self):
        result = {"kind": "ordered_subsequence", "items": [_encode_value(v) for v in self.items]}
        # Emitted only when set, so rows sealed without it keep their bytes.
        if self.partial:
            result["partial"] = True
        return result


@dataclass(frozen=True)
class FieldIn:
    field: str
    accepted: frozenset
    negated: bool = False

    def __post_init__(self):
        object.__setattr__(self, "accepted", frozenset(self.accepted))
        if type(self.negated) is not bool:  # pylint: disable=unidiomatic-typecheck
            raise ValueError("negated must be a boolean")

    def to_dict(self):
        result = {"field": self.field, "accepted": _sorted_values(self.accepted)}
        if self.negated:
            result["negated"] = True
        return result

    @classmethod
    def from_dict(cls, value):
        return cls(value["field"], frozenset(_decode_value(v) for v in value["accepted"]),
                   value.get("negated", False))


@dataclass(frozen=True)
class FieldContains:
    field: str
    member: Any

    def __post_init__(self):
        object.__setattr__(self, "member", _freeze(self.member))

    def to_dict(self):
        return {"field": self.field, "contains": _encode_value(self.member)}

    @classmethod
    def from_dict(cls, value):
        return cls(value["field"], _decode_value(value["contains"]))


@dataclass(frozen=True)
class Conditional(_Expectation):
    alternatives: tuple[tuple[FieldIn | None, Expectation], ...]

    def __post_init__(self):
        object.__setattr__(self, "alternatives", tuple(tuple(pair) for pair in self.alternatives))

    def to_dict(self):
        return {"kind": "conditional", "alternatives": [
            [condition.to_dict() if condition is not None else None, expected.to_dict()]
            for condition, expected in self.alternatives]}


@dataclass(frozen=True)
class Ref:
    """One field of another family's records, named by device, category and cell.

    ``key=None`` reads the record with the evaluated subject's own key; a literal key reads
    one record; ``"*"`` reads every record's field as a sorted sequence.
    """
    device: str
    category: str
    cell: Cell
    key: str | None
    field: str

    def __post_init__(self):
        if isinstance(self.cell, Mapping):
            object.__setattr__(self, "cell", Cell.from_dict(self.cell))
        if (not all(isinstance(value, str) and value for value in (self.device, self.category, self.field))
                or not isinstance(self.cell, Cell)
                or not (self.key is None or (isinstance(self.key, str) and self.key))):
            raise ValueError("a reference needs a device, category, cell, key and field")

    def to_dict(self):
        return {"device": self.device, "category": self.category, "cell": self.cell.to_dict(),
                "key": self.key, "field": self.field}

    @classmethod
    def from_dict(cls, value):
        if not isinstance(value, Mapping) or set(value) != {"device", "category", "cell", "key", "field"}:
            raise ValueError("malformed reference")
        return cls(value["device"], value["category"], Cell.from_dict(value["cell"]), value["key"],
                   value["field"])


@dataclass(frozen=True)
class Derived(_Expectation):
    """An expectation computed at decide by the category function from referenced values."""
    function: str
    inputs: tuple[Ref, ...]

    def __post_init__(self):
        inputs = tuple(Ref.from_dict(item) if isinstance(item, Mapping) else item for item in self.inputs)
        if (not isinstance(self.function, str) or not self.function or not inputs
                or not all(isinstance(item, Ref) for item in inputs)):
            raise ValueError("a derived expectation needs a function name and references")
        object.__setattr__(self, "inputs", inputs)

    def to_dict(self):
        return {"kind": "derived", "function": self.function,
                "inputs": [item.to_dict() for item in self.inputs]}


Expectation = Equals | AtLeast | OneOf | SubsetOf | OrderedEquals | OrderedSubsequence | Conditional | Derived
PLAIN_EXPECTATIONS = (Equals, OneOf, SubsetOf, OrderedEquals, OrderedSubsequence, Conditional)


def joint(row) -> bool:
    """Whether a row reads another family: through evidence or a derived expectation."""
    return getattr(row, "evidence", None) is not None or isinstance(row.expected, Derived)


class RowStatus(StrEnum):
    PROVEN = "PROVEN"
    REFUTED = "REFUTED"
    UNKNOWN = "UNKNOWN"


ROW_REASONS = frozenset({"value_differs", "subject_missing", "condition_unmet", "field_missing"})
ROW_REASONS |= UNREADABLE_REASONS | {"counter_reset"}
ROW_REASONS |= frozenset({"scope_undetermined"})


@dataclass(frozen=True)
class RowOutcome:
    status: RowStatus
    reason: str | None = None
    detail: str | None = None
    # An UNKNOWN whose inputs are fixed: no later read can change it, so the claim ends at once.
    terminal: bool = False

    def __post_init__(self):
        object.__setattr__(self, "status", RowStatus(self.status))
        if type(self.terminal) is not bool:  # pylint: disable=unidiomatic-typecheck
            raise ValueError("terminal must be a boolean")
        if self.terminal and self.status is not RowStatus.UNKNOWN:
            raise ValueError("only an UNKNOWN outcome can be terminal")
        allowed = {RowStatus.PROVEN: {None}, RowStatus.REFUTED: {"value_differs", "subject_missing"},
                   RowStatus.UNKNOWN: {"condition_unmet", "field_missing", "counter_reset", "scope_undetermined"} | UNREADABLE_REASONS}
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
    if kind == "derived" and set(value) == {"kind", "function", "inputs"} and isinstance(value["inputs"], list):
        return Derived(value["function"], tuple(Ref.from_dict(item) for item in value["inputs"]))
    if kind == "equals" and set(value) == {"kind", "value"}:
        return Equals(_decode_value(value["value"]))
    if kind == "at_least" and set(value) == {"kind", "value"}:
        return AtLeast(value["value"])
    if kind == "one_of" and set(value) == {"kind", "values"}:
        return OneOf(frozenset(_decode_value(v) for v in value["values"]))
    if kind == "subset_of" and set(value) == {"kind", "items"}:
        return SubsetOf(tuple(_decode_value(v) for v in value["items"]))
    if kind in {"ordered_equals", "ordered_subsequence"} and set(value) == {"kind", "items"}:
        variant = OrderedEquals if kind == "ordered_equals" else OrderedSubsequence
        return variant(tuple(_decode_value(v) for v in value["items"]))
    if (kind == "ordered_subsequence" and set(value) == {"kind", "items", "partial"}
            and value["partial"] is True):
        return OrderedSubsequence(tuple(_decode_value(v) for v in value["items"]), partial=True)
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

    def unreadable_fields(self, fact: FactRecord):
        names = {self.field}

        def conditions(expected):
            for condition, alternative in getattr(expected, "alternatives", ()):
                if condition is not None:
                    names.add(condition.field)
                conditions(alternative)

        conditions(self.expected)
        if "*" in fact.unreadable or self.field in fact.unreadable:
            return sorted(names if "*" in fact.unreadable else {self.field})
        from ansible_collections.converg.verify.plugins.plugin_utils.engine import (
            evaluate_expectation,
        )

        if self.field not in fact.values:
            return []
        outcome = evaluate_expectation(self.expected, fact.values[self.field], fact)
        # Unreachable alternatives do not read their condition fields.
        return sorted(names.intersection(fact.unreadable)) if outcome.reason in UNREADABLE_REASONS else []

    def unreadable_reasons(self, fact: FactRecord) -> dict[str, str]:
        return {name: fact.reason_for(name) for name in self.unreadable_fields(fact)}

    def holds(self, fact: FactRecord):
        from ansible_collections.converg.verify.plugins.plugin_utils.engine import (
            evaluate_expectation,
        )

        return not self.unreadable_fields(fact) and self.field in fact.values and evaluate_expectation(
            self.expected, fact.values[self.field], fact).status is RowStatus.PROVEN


class WitnessKind(StrEnum):
    DURATION = "duration"
    EPOCH = "epoch"


@dataclass(frozen=True)
class Certified:
    grain: int
    low: int
    high: int
    when: FieldIn | None
    semantics: str


@dataclass(frozen=True)
class WitnessSource:
    name: str
    kind: WitnessKind
    basis: str
    certified: tuple[Certified, ...] = ()
    vacuous: str | None = None
    resets_on: tuple[str, ...] = ()
    anchor_read: str | None = None
    resets_on_leaving: bool = field(kw_only=True)

    def entry_for(self, age, values):
        """Recheck the rendering against the source's certified ranges and lemma."""
        from ansible_collections.converg.verify.plugins.plugin_utils.timing import (
            finite_nonnegative,
        )

        if not isinstance(age, Mapping) or age.get("basis") != self.basis:
            return None
        grain, seconds = age.get("granularity_seconds"), age.get("seconds")
        if type(grain) is not int or not finite_nonnegative(seconds):  # pylint: disable=unidiomatic-typecheck
            return None
        for entry in self.certified:
            if (grain == entry.grain and entry.low <= seconds < entry.high
                    and (self.kind is WitnessKind.EPOCH or seconds % grain == 0)
                    and age.get("semantics") == entry.semantics
                    and (entry.when is None or any(
                        values_equal(values.get(entry.when.field), value) for value in entry.when.accepted))):
                return entry
        return None


@dataclass(frozen=True)
class PreservationSpec:
    """How a category's unnamed subjects are judged healthy and what the scope is called."""
    health: Health
    witness: str | None
    describe: Callable[[Cell, int | None], str]
    # Empty selects every unnamed record. describe names a declared population in plain words.
    population: tuple[FieldIn, ...] = ()
    kept: tuple[str, ...] = ()

    def __post_init__(self):
        object.__setattr__(self, "population", tuple(self.population))
        object.__setattr__(self, "kept", tuple(self.kept))
        if len(set(self.kept)) != len(self.kept) or any(not isinstance(name, str) for name in self.kept):
            raise ValueError("kept fields must be distinct names")
        if not callable(self.describe):
            raise TypeError("preservation has no scope description")

    def scope(self, cell: Cell, count: int | None = None) -> str:
        description = self.describe(cell, count)
        if not isinstance(description, str) or not description.strip():
            raise ValueError("preservation has an invalid scope description")
        return description


@dataclass(frozen=True)
class ClaimKind:
    """One kind of obligation a category derives, and every read it needs on any platform."""
    name: str
    reads: tuple[str, ...]
    temporal: bool = False
    # What the verdict says is missing when the kind was never observed.
    missing: str | None = None
    # The witness field whose certified age can license an interval for this kind's temporal
    # rows. None: sampled points at most. Derivation checks the kind's rows agree.
    witness: str | None = None
    # Distinguish claims in the same cell when they prove different things.
    scope_label: str | None = None
    scope_notice: str | None = None

    def __post_init__(self):
        object.__setattr__(self, "reads", tuple(self.reads))
        if not self.reads or len(set(self.reads)) != len(self.reads):
            raise ValueError(f"claim kind {self.name!r} needs distinct reads")
        if self.witness is not None and not self.temporal:
            raise ValueError(f"claim kind {self.name!r} is a point claim and cannot name a witness")

    def check_rows(self, rows):
        """Refuse temporal rows whose interval licence disagrees with the declared witness.

        A point kind is licensed once at the read whatever its rows say, so it is not checked.
        A joint row is a bound, not a proof: it never licenses an interval.
        """
        for row in rows:
            if joint(row) and row.ceiling == "interval":
                raise ValueError(f"claim kind {self.name!r} row {row.field} reads another family "
                                 "and cannot license an interval")
        if not self.temporal:
            return
        for row in rows:
            if row.temporal == "point":
                continue
            interval = row.ceiling == "interval" and row.witness is not None
            if interval != (self.witness is not None) or (interval and row.witness != self.witness):
                raise ValueError(
                    f"claim kind {self.name!r} declares witness {self.witness!r}, but its "
                    f"{row.field} row licenses {row.ceiling} with witness {row.witness!r}")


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
    # The family the actual value is read from, when it is not the subject's own record.
    evidence: Ref | None = None

    def __post_init__(self):
        if self.evidence is not None and not isinstance(self.evidence, Ref):
            raise ValueError("row evidence must be a reference")

    def to_dict(self):
        result = {**self.__dict__, "subject": self.subject.to_dict(), "polarity": self.polarity.value,
                  "expected": self.expected.to_dict()}
        # An omitted wire code inherits failure_code, as rows did before absence was separate.
        if self.missing_code == self.failure_code:
            result.pop("missing_code")
        # Emitted only when set, so rows sealed without it keep their bytes.
        if self.evidence is None:
            result.pop("evidence")
        else:
            result["evidence"] = self.evidence.to_dict()
        return result

    @classmethod
    def from_dict(cls, value):
        return cls(**{**value, "subject": SubjectKey.from_dict(value["subject"]),
                      "polarity": Polarity(value["polarity"]),
                      "expected": expectation_from_dict(value["expected"]),
                      "missing_code": value.get("missing_code", value.get("failure_code", "STATE_MISMATCH")),
                      **({"evidence": Ref.from_dict(value["evidence"])} if "evidence" in value else {})})


@dataclass(frozen=True)
class Scope:
    device: str
    cell: Cell
    where: tuple[FieldIn | FieldContains, ...] = ()
    category: str | None = None
    selection: Mapping | None = None

    def __post_init__(self):
        object.__setattr__(self, "where", tuple(self.where))
        if not all(isinstance(condition, (FieldIn, FieldContains)) for condition in self.where):
            raise ValueError("unknown scope condition")
        if self.selection is not None:
            if not isinstance(self.selection, Mapping) or not isinstance(self.category, str) or not self.category:
                raise ValueError("scope selection needs a mapping and category")
            object.__setattr__(self, "selection", _freeze(self.selection))

    def to_dict(self):
        result = {"device": self.device, "cell": self.cell.to_dict(),
                  "where": [condition.to_dict() for condition in self.where]}
        if self.category is not None:
            result["category"] = self.category
        if self.selection is not None:
            result["selection"] = _selection_value(self.selection)
        return result

    @classmethod
    def from_dict(cls, value):
        return cls(value["device"], Cell.from_dict(value["cell"]),
                   tuple((FieldContains if "contains" in condition else FieldIn).from_dict(condition)
                         for condition in value["where"]), value.get("category"), value.get("selection"))


class Quantifier(StrEnum):
    EACH = "each"


@dataclass(frozen=True)
class SetRow:
    scope: Scope
    quantifier: Quantifier
    field: str
    expected: Expectation
    polarity: Polarity
    temporal: str
    ceiling: str
    human_read: str
    at_least: int = 1
    failure_code: str = "STATE_MISMATCH"
    detail: str = "obligation is false"
    witness: str | None = None
    missing_detail: str | None = None
    missing_code: str = "STATE_MISMATCH"

    empty_detail: str | None = None
    evidence: Ref | None = None

    def __post_init__(self):
        object.__setattr__(self, "quantifier", Quantifier(self.quantifier))
        if self.evidence is not None and not isinstance(self.evidence, Ref):
            raise ValueError("row evidence must be a reference")
        if type(self.at_least) is not int or self.at_least < 0:  # pylint: disable=unidiomatic-typecheck
            raise ValueError("a set row needs at least one member or a zero minimum with detail")
        if self.at_least == 0 and (not isinstance(self.empty_detail, str) or not self.empty_detail.strip()):
            raise ValueError("a zero minimum needs empty_detail")
        if self.empty_detail is not None:
            from ansible_collections.converg.verify.plugins.plugin_utils.artifact import (
                ArtifactError,
                _safe_message,
            )
            try:
                _safe_message(self.empty_detail, "empty_detail")
            except ArtifactError as error:
                raise ValueError(str(error)) from error

    def for_subject(self, subject):
        return Row(subject, self.field, self.expected, self.polarity, self.temporal,
                   self.ceiling, self.human_read, self.failure_code, self.detail,
                   self.witness, self.missing_detail, self.missing_code, self.evidence)

    def to_dict(self):
        result = {**self.__dict__, "row_kind": "set", "scope": self.scope.to_dict(),
                  "quantifier": self.quantifier.value, "polarity": self.polarity.value,
                  "expected": self.expected.to_dict()}
        if self.empty_detail is None:
            result.pop("empty_detail")
        if self.missing_code == self.failure_code:
            result.pop("missing_code")
        if self.evidence is None:
            result.pop("evidence")
        else:
            result["evidence"] = self.evidence.to_dict()
        return result

    @classmethod
    def from_dict(cls, value):
        payload = dict(value)
        if payload.pop("row_kind") != "set":
            raise ValueError("unknown row kind")
        return cls(**{**payload, "scope": Scope.from_dict(payload["scope"]),
                      "polarity": Polarity(payload["polarity"]),
                      "expected": expectation_from_dict(payload["expected"]),
                      "missing_code": payload.get("missing_code", payload.get("failure_code", "STATE_MISMATCH")),
                      **({"evidence": Ref.from_dict(payload["evidence"])} if "evidence" in payload else {})})


def row_from_dict(value):
    if "row_kind" not in value:
        return Row.from_dict(value)
    if value["row_kind"] == "set":
        return SetRow.from_dict(value)
    raise ValueError("unknown row kind")


class ReadUnavailableError(ValueError):
    """A requested platform and cell have no declared read."""


@dataclass(frozen=True)
class ScopeSelection:
    """The records a scope hook selected, and one safe sentence on what decided the selection."""

    records: tuple[FactRecord, ...]
    detail: str

    def __post_init__(self):
        object.__setattr__(self, "records", tuple(self.records))
        from ansible_collections.converg.verify.plugins.plugin_utils.artifact import (
            ArtifactError,
            _safe_message,
        )
        try:
            _safe_message(self.detail, "scope selection detail")
        except ArtifactError as error:
            raise ValueError(str(error)) from error


@dataclass(frozen=True)
class Category:
    name: str
    cells: tuple[str, ...]
    attributes: tuple[Attribute, ...]
    fields: tuple[FactField, ...]
    kinds: tuple[ClaimKind, ...]
    omega: Callable
    rows: Callable
    decode: Callable
    describe: Callable[[Cell], str]
    # Which subject keys intent may name. A read may declare a wider key domain of its own.
    key_domain: Callable[[str], bool]
    preservation: PreservationSpec
    creatable: bool = False
    conflicts: Callable[[list[AssertionSet]], None] | None = None
    select_scope: Callable | None = None
    # Named functions a Derived expectation calls at decide; each returns a plain expectation.
    functions: Mapping[str, Callable] = field(default_factory=lambda: MappingProxyType({}))
    # The attributes a deleting expression may carry as asserted context: they describe what
    # was deleted and never claim that a value is configured.
    deletion_context: frozenset[str] = frozenset()
    # The sequence attribute in which composition carries, on a deletion, the context each
    # earlier expression of the same subject held in the run, one mapping per expression.
    deletion_history: str | None = None
    # Only these attributes may describe the block itself, with an empty subject key.
    block_attributes: frozenset[str] = frozenset()

    def __post_init__(self):
        object.__setattr__(self, "kinds", tuple(self.kinds))
        object.__setattr__(self, "deletion_context", frozenset(self.deletion_context))
        kinds = {attribute.name: attribute.kind for attribute in self.attributes}
        object.__setattr__(self, "block_attributes", frozenset(self.block_attributes))
        if not self.block_attributes <= kinds.keys():
            raise ValueError("block attributes must name attributes of the category")
        if any(name not in kinds or kinds[name] is Kind.PRESENCE for name in self.deletion_context):
            raise ValueError("deletion context must name non-presence attributes of the category")
        if self.deletion_history is not None and (
                kinds.get(self.deletion_history) is not Kind.SEQUENCE or self.deletion_history in self.deletion_context
                or not self.deletion_context):
            raise ValueError("deletion history must name a sequence attribute outside a declared deletion context")
        if self.deletion_context and self.deletion_history is None:
            raise ValueError("deletion context needs a deletion history attribute for earlier expressions")
        if not isinstance(self.functions, Mapping) or not all(
                isinstance(name, str) and name and callable(function) for name, function in self.functions.items()):
            raise ValueError(f"category {self.name!r} functions must map names to callables")
        object.__setattr__(self, "functions", MappingProxyType(dict(self.functions)))
        if isinstance(self.preservation, PreservationSpec) and any(
                not any(field.name == name and field.role is Role.CONFIG for field in self.fields)
                for name in self.preservation.kept):
            raise ValueError("kept fields must name category CONFIG fields")
        if len({kind.name for kind in self.kinds}) != len(self.kinds):
            raise ValueError(f"category {self.name!r} declares a claim kind twice")

    @property
    def temporal_kinds(self) -> frozenset[str]:
        return frozenset(kind.name for kind in self.kinds if kind.temporal)

    @property
    def vocabulary(self) -> Mapping[str, str]:
        # Category-specific diagnostics are data; the preservation decision is generic.
        return MappingProxyType({kind.name: kind.missing for kind in self.kinds
                                 if kind.missing is not None})

    def kind(self, name) -> ClaimKind:
        try:
            return next(kind for kind in self.kinds if kind.name == name)
        except StopIteration as error:
            raise ValueError(f"category {self.name!r} declares no claim kind {name!r}") from error

    def describe_domain(self, cell: Cell) -> str:
        description = self.describe(cell)
        if not isinstance(description, str) or not description.strip():
            raise ValueError(f"category {self.name!r} has an invalid intent domain description")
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


def _selection_value(value):
    if isinstance(value, Mapping):
        return {key: _selection_value(child) for key, child in value.items()}
    if isinstance(value, tuple):
        return [_selection_value(child) for child in value]
    return deepcopy(value)
