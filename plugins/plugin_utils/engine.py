# SPDX-License-Identifier: GPL-3.0-or-later
"""Category-independent composition, row evaluation, and preservation decisions."""
from __future__ import annotations

from dataclasses import replace

from ansible_collections.converg.verify.plugins.plugin_utils.contract import (
    STATE_SEMANTICS,
    Assertion,
    AssertionSet,
    Conditional,
    Equals,
    Kind,
    OneOf,
    OrderedEquals,
    OrderedSubsequence,
    Polarity,
    ReadUnavailableError,
    RowOutcome,
    RowStatus,
    evidence_ceiling,
)


class CompositionConflict(ValueError):
    pass


def assert_named(category, binding, subject, values, state="merged", sources=()):
    semantics = STATE_SEMANTICS.get(state)
    if semantics is None or not semantics.admitted:
        raise ValueError(f"state {state!r} is not admitted")
    if set(subject.cell.to_dict()) != set(category.cells):
        raise ValueError("wrong cell discriminators")
    assertions = []
    for name, value in values.items():
        spec = category.attribute(name)
        admission(category, binding, name)
        if spec.kind == Kind.PRESENCE and not category.creatable:
            raise ValueError("subject class cannot be created")
        if not spec.domain(value):
            raise ValueError(f"invalid attribute {name}")
        assertions.append(Assertion(name, value, semantics.named))
    return AssertionSet(category.name, subject, binding.platform, tuple(assertions), tuple(sources))


def compose(category, assertion_sets, bindings_by_platform):
    composed = {}
    source_by_attribute = {}
    for item in assertion_sets:
        if item.category != category.name:
            raise ValueError("different category")
        previous = composed.get(item.subject)
        if previous is not None and previous.platform != item.platform:
            raise ValueError("different platforms for one subject")
        values = {a.attribute: a for a in previous.assertions} if previous else {}
        for assertion in item.assertions:
            spec = category.attribute(assertion.attribute)
            admission(category, bindings_by_platform.get(item.platform), assertion.attribute,
                      platform=item.platform)
            if assertion.polarity != Polarity.ASSERTED or not spec.domain(assertion.value):
                raise ValueError("unadmitted assertion polarity or value")
            old = values.get(assertion.attribute)
            if old is not None and spec.reject_conflict and old.value != assertion.value:
                first = source_by_attribute[item.subject, assertion.attribute]
                raise CompositionConflict(
                    f"conflicting {assertion.attribute} for {item.device} neighbor {item.peer} "
                    f"in sequences {first} and {item.sources[0]}: {old.value} and {assertion.value}"
                )
            if old is not None and spec.kind == Kind.SET:
                assertion = replace(assertion, value=frozenset(old.value) | frozenset(assertion.value))
            if old is not None and spec.kind == Kind.MAP:
                assertion = replace(assertion, value={**old.value, **assertion.value})
            if old is not None and spec.kind == Kind.SEQUENCE:
                assertion = replace(assertion, value=tuple(old.value) + tuple(assertion.value))
            values[assertion.attribute] = assertion
            source_by_attribute.setdefault((item.subject, assertion.attribute),
                                           item.sources[0] if item.sources else 0)
        composed[item.subject] = replace(
            item, assertions=tuple(values.values()),
            sources=(previous.sources if previous else ()) + item.sources,
        )
    return [composed[key] for key in sorted(composed)]


def fill_defaults(category, binding, item):
    assertions = list(item.assertions)
    named = {a.attribute for a in assertions}
    for spec in category.attributes:
        for rule in spec.defaults:
            if rule.platform == item.platform and spec.name not in named:
                admission(category, binding, spec.name, platform=item.platform)
                if not rule.justification or not spec.domain(rule.value):
                    raise ValueError("invalid platform default")
                assertions.append(Assertion(spec.name, rule.value, Polarity.DEFAULT))
    return replace(item, assertions=tuple(assertions))


def admission(category, binding, attribute, *, platform=None):
    platform = binding.platform if binding is not None else platform
    try:
        declared = next(a for a in (() if binding is None else binding.admissions)
                        if a.attribute == attribute)
        validate_admission(category, binding, declared)
        return declared
    except StopIteration as error:
        raise ValueError(f"unadmitted attribute {attribute} on {platform}") from error


def validate_admission(category, binding, admission):
    read = next(iter(binding.reads), None)
    if (read is None or not read.certified or not admission.justification
            or not admission.negative_fixture or not admission.human_read):
        raise ValueError("incomplete admission evidence")
    if admission.witness and not read.witnesses:
        raise ValueError("point-only platform cannot admit an interval")
    return evidence_ceiling(category.fields, admission.field, witness=admission.witness)


def evaluate_row(row, fact):
    """Evaluate a sealed expectation within its subject and evidence ceiling."""
    if (row.polarity is Polarity.ABSENT and row.field == "present" and fact is not None
            and row.subject == fact.subject):
        return RowOutcome(RowStatus.REFUTED, "value_differs")
    if row.polarity not in {Polarity.ASSERTED, Polarity.DEFAULT}:
        raise ValueError("absence assertions are not executable")
    if fact is None:
        return RowOutcome(RowStatus.REFUTED, "subject_missing")
    if row.subject != fact.subject:
        raise ValueError("fact belongs to a different subject or cell")
    ceiling = evidence_ceiling(fact.fields, row.field, witness=row.witness)
    levels = {"point": 0, "points": 1, "interval": 2}
    if row.ceiling not in levels or levels[row.ceiling] > levels[ceiling]:
        raise ValueError("row exceeds its field role evidence ceiling")
    if row.field != "present" and (row.field in fact.unreadable or "*" in fact.unreadable):
        return RowOutcome(RowStatus.UNKNOWN, "field_unreadable")
    if row.field not in fact.values:
        if not fact.field(row.field).optional:
            raise ValueError("required fact field is missing")
        return RowOutcome(RowStatus.UNKNOWN, "field_missing")
    return evaluate_expectation(row.expected, fact.values[row.field], fact)


def _comparison(holds):
    return RowOutcome(RowStatus.PROVEN) if holds else RowOutcome(RowStatus.REFUTED, "value_differs")


def evaluate_expectation(expected, actual, fact=None):
    """Evaluate a sealed predicate, retaining unknowns and the selected alternative."""
    if isinstance(expected, Conditional):
        for number, (condition, alternative) in enumerate(expected.alternatives):
            if condition is not None:
                if fact is not None and (condition.field in fact.unreadable or "*" in fact.unreadable):
                    return RowOutcome(RowStatus.UNKNOWN, "field_unreadable")
                if fact is None or condition.field not in fact.values:
                    continue
                matched = evaluate_expectation(OneOf(condition.accepted),
                                               fact.values[condition.field], fact)
                if matched.status is not RowStatus.PROVEN:
                    continue
            outcome = evaluate_expectation(alternative, actual, fact)
            if outcome.status is RowStatus.PROVEN:
                when = ("otherwise" if condition is None else
                        f"{condition.field} in {sorted(condition.accepted, key=repr)!r}")
                detail = f"alternative {number}: {when}; {_expectation_text(alternative)}"
                if outcome.detail:
                    detail += f"; {outcome.detail}"
                return replace(outcome, detail=detail)
            return outcome
        return RowOutcome(RowStatus.UNKNOWN, "condition_unmet")
    if isinstance(expected, Equals):
        return _comparison(type(actual) is type(expected.value) and actual == expected.value)
    if isinstance(expected, OneOf):
        return _comparison(any(type(actual) is type(value) and actual == value for value in expected.values))
    if isinstance(expected, OrderedEquals):
        return _comparison(isinstance(actual, (tuple, list)) and len(actual) == len(expected.items) and all(
            evaluate_expectation(Equals(value), found, fact).status is RowStatus.PROVEN
            for value, found in zip(expected.items, actual)))
    if isinstance(expected, OrderedSubsequence):
        if not isinstance(actual, (tuple, list)):
            return _comparison(False)
        remaining = iter(actual)
        return _comparison(all(any(evaluate_expectation(Equals(value), found, fact).status is RowStatus.PROVEN
                                   for found in remaining) for value in expected.items))
    raise ValueError("unknown expectation")


def _expectation_text(expected):
    if isinstance(expected, Equals):
        return f"equals {expected.value!r}"
    if isinstance(expected, OneOf):
        return f"one of {sorted(expected.values, key=repr)!r}"
    if isinstance(expected, OrderedEquals):
        return f"ordered equals {expected.items!r}"
    if isinstance(expected, OrderedSubsequence):
        return f"ordered subsequence {expected.items!r}"
    return "conditional alternative"


def preservation_population(facts, named_subjects):
    return [fact for fact in facts if fact.subject not in set(named_subjects)]


def preservation_outcome(category, fact, read, skew, shortest, longest):
    if not read.certified or not read.witnesses:
        return "UNKNOWN", None
    evidence_ceiling(fact.fields, category.health.field, witness=category.witness.field)
    bounds = category.witness.bounds(fact, skew)
    if bounds is None:
        return "UNKNOWN", None
    low, high = bounds
    healthy = category.health.holds(fact)
    status = ("PRESERVED" if low >= longest else
              ("REESTABLISHED" if healthy else "REFUTED") if high < shortest else "UNKNOWN")
    return status, bounds


def validate_assertions(category, binding, item):
    if binding is None:
        raise ReadUnavailableError(
            f"uncertified read cell or platform: {item.platform}, {item.cell!r}")
    binding.read(item.cell)
    for assertion in item.assertions:
        spec = category.attribute(assertion.attribute)
        admission(category, binding, spec.name, platform=item.platform)
        if not spec.domain(assertion.value):
            raise ValueError("invalid assertion value")
        if assertion.polarity == Polarity.DEFAULT:
            if not any(rule.platform == item.platform and rule.value == assertion.value
                       for rule in spec.defaults):
                raise ValueError("unlicensed default assertion")
        elif assertion.polarity != Polarity.ASSERTED:
            raise ValueError("absence assertions are not executable")
