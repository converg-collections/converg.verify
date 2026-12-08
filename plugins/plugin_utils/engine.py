# SPDX-License-Identifier: GPL-3.0-or-later
"""Category-independent composition, row evaluation, and preservation decisions."""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, replace
from inspect import Parameter, signature

from ansible_collections.converg.verify.plugins.plugin_utils.age import CLOCK_DRIFT_BOUND_PPM
from ansible_collections.converg.verify.plugins.plugin_utils.contract import (
    PLAIN_EXPECTATIONS,
    STATE_SEMANTICS,
    Assertion,
    AssertionSet,
    AtLeast,
    Cell,
    Conditional,
    Derived,
    Equals,
    FieldContains,
    Kind,
    OneOf,
    OrderedEquals,
    OrderedSubsequence,
    Polarity,
    ReadUnavailableError,
    Role,
    RowOutcome,
    RowStatus,
    ScopeSelection,
    SetRow,
    SubjectKey,
    SubsetOf,
    evidence_ceiling,
    joint,
    values_equal,
)


class CompositionConflict(ValueError):
    pass


class RetirementIntegrityError(ValueError):
    """A block rewrite retired a subject without a covering absence claim."""


@dataclass(frozen=True)
class BlockRewrite:
    category: str
    platform: str
    device: str
    sequence: int
    blocks: tuple[tuple[Cell, tuple[str, ...]], ...]
    reached_cells: tuple[Cell, ...]
    named: tuple[SubjectKey, ...]
    retired: tuple[SubjectKey, ...]


def _admitted_state(category, state, attributes):
    """Return the state's semantics when it executes for every named attribute kind."""
    semantics = STATE_SEMANTICS.get(state)
    kinds = {category.attribute(name).kind for name in attributes}
    if semantics is None or not semantics.admitted_kinds or not kinds <= semantics.admitted_kinds:
        raise ValueError(f"state (type {type(state).__name__}) is not admitted")
    return semantics


def assert_named(category, binding, subject, values, state="merged", sources=(), *, context=None, resets=None, block=None):
    """Name a subject's values in one state; a deleting state may add declared context.

    Context describes what was deleted. Each value is asserted, after the absent ones, and is
    never a claim that the value is configured. Resets names the attributes a replaced
    expression resets when it leaves them unnamed; None means every unnamed attribute.
    """
    semantics = _admitted_state(category, state, values)
    if set(subject.cell.to_dict()) != set(category.cells):
        raise ValueError("wrong cell discriminators")
    if block is not None:
        if (not isinstance(block, tuple) or not all(isinstance(name, str) for name in block)
                or len(set(block)) != len(block) or not set(block) <= set(category.cells)):
            raise ValueError("block must name distinct category cell dimensions")
        if semantics.unnamed_attributes is not Polarity.DEFAULT:
            raise ValueError("block needs a replacing state")
    if subject.key == "":
        if not category.block_attributes:
            raise ValueError("empty subject key needs declared block attributes")
        if not (set(values) | set(context or ())) <= category.block_attributes:
            raise ValueError("empty subject key may name only block attributes")
    elif not category.key_domain(subject.key):
        raise ValueError(f"subject key is outside the {category.name} key domain")
    assertions = []
    for name, value in values.items():
        spec = category.attribute(name)
        admission(category, binding, name)
        if spec.kind == Kind.PRESENCE and not category.creatable:
            raise ValueError("subject class cannot be created")
        if not spec.domain(value):
            raise ValueError(f"invalid attribute {name}")
        assertions.append(Assertion(name, value, semantics.named))
    if context is not None:
        if semantics.named is not Polarity.ABSENT:
            raise ValueError("deletion context needs a deleting state")
        for name, value in context.items():
            if name not in category.deletion_context:
                raise ValueError(f"deletion context is not declared for {name}")
            admission(category, binding, name)
            if not category.attribute(name).domain(value):
                raise ValueError(f"invalid attribute {name}")
            assertions.append(Assertion(name, value, Polarity.ASSERTED))
    if resets is not None and not set(resets) <= {spec.name for spec in category.attributes}:
        raise ValueError("resets names an attribute outside the category")
    return AssertionSet(category.name, subject, binding.platform, tuple(assertions), tuple(sources),
                        state, resets, block)


def _context_value(value):
    """A context value as JSON-native data, so earlier context can be sealed with the deletion."""
    if isinstance(value, Mapping):
        return {key: _context_value(child) for key, child in value.items()}
    if isinstance(value, (set, frozenset)):
        return [_context_value(child) for child in sorted(value, key=lambda child: (type(child).__name__, repr(child)))]
    if isinstance(value, (tuple, list)):
        return [_context_value(child) for child in value]
    return value


def compose(category, assertion_sets, bindings_by_platform, *, retirement_audit=None, trace=None):
    """Compose expressions in run order by the declared merge rules.

    An optional trace collector is told, at each point below, which rule acted on which
    value. It never changes the composed result.
    """
    assertion_sets = tuple(assertion_sets)
    rewrites = {}
    for index, item in enumerate(assertion_sets):
        if item.block is not None:
            task = (item.device, item.sources[0] if item.sources else index)
            rewrites.setdefault(task, []).append(item)
    composed = {}
    source_by_attribute = {}
    # The deletion context each expression of a subject left, in run order: a later deletion
    # carries it as a union, so whatever an earlier task made the subject select stays in scope.
    history = {}
    for index, item in enumerate(assertion_sets):
        if item.category != category.name:
            raise ValueError("different category")
        task = (item.device, item.sources[0] if item.sources else index)
        rewrite = rewrites.pop(task, ())
        if rewrite:
            named = {expression.subject for expression in rewrite}
            retired = [subject for subject in composed if subject not in named
                       and any(_inside_block(subject, expression) for expression in rewrite)]
            if retirement_audit is not None:
                reached = {expression.cell for expression in rewrite} | {
                    subject.cell for subject in composed
                    if any(_inside_block(subject, expression) for expression in rewrite)}
                retirement_audit.append(BlockRewrite(
                    category.name, item.platform, item.device, task[1],
                    tuple(sorted({(expression.cell, expression.block) for expression in rewrite})),
                    tuple(sorted(reached)), tuple(sorted(named)), tuple(sorted(retired)),
                ))
            for subject in retired:
                if trace is not None:
                    trace.ended(category.name, index, subject, "retired")
                del composed[subject]
                for key in [key for key in source_by_attribute if key[0] == subject]:
                    del source_by_attribute[key]
                history.pop(subject, None)
        previous = composed.get(item.subject)
        if previous is not None and previous.platform != item.platform:
            raise ValueError("different platforms for one subject")
        semantics = _admitted_state(category, item.state, [a.attribute for a in item.assertions])
        replacing = semantics.unnamed_attributes is Polarity.DEFAULT
        for assertion in item.assertions:
            spec = category.attribute(assertion.attribute)
            admission(category, bindings_by_platform.get(item.platform), assertion.attribute,
                      platform=item.platform)
            if assertion.polarity not in {Polarity.ASSERTED, Polarity.ABSENT} or not spec.domain(assertion.value):
                raise ValueError("unadmitted assertion polarity or value")
            if assertion.polarity is Polarity.ABSENT and spec.kind not in {Kind.PRESENCE, Kind.SEQUENCE}:
                raise ValueError("absence is a presence or sequence claim")
        deleting = _absent_subject(category, item)
        if category.deletion_history is not None and any(
                a.attribute == category.deletion_history for a in item.assertions):
            raise ValueError(f"deletion history {category.deletion_history} is composed, never expressed")
        if deleting:
            undeclared = next((a.attribute for a in item.assertions if a.polarity is Polarity.ASSERTED
                               and a.attribute not in category.deletion_context), None)
            if undeclared is not None:
                raise ValueError(f"deletion context is not declared for {undeclared}")
        # A deleted subject holds nothing earlier; a later write recreates it from nothing.
        recreating = (previous is not None and _absent_subject(category, previous)
                      and any(a.polarity is Polarity.ASSERTED for a in item.assertions))
        if trace is not None and previous is not None and (deleting or recreating):
            trace.ended(category.name, index, item.subject, "retired" if deleting else "superseded")
        if deleting or recreating:
            for key in [key for key in source_by_attribute if key[0] == item.subject]:
                del source_by_attribute[key]
        if deleting:
            # The deletion's own absence and context only; nothing an earlier task configured.
            values = {a.attribute: a for a in item.assertions
                      if (category.attribute(a.attribute).kind is Kind.PRESENCE and a.polarity is Polarity.ABSENT)
                      or (a.polarity is Polarity.ASSERTED and a.attribute in category.deletion_context)}
            earlier = history.get(item.subject, ())
            if earlier:
                carried = Assertion(category.deletion_history, tuple(earlier), Polarity.ASSERTED)
                admission(category, bindings_by_platform.get(item.platform), carried.attribute,
                          platform=item.platform)
                if not category.attribute(carried.attribute).domain(carried.value):
                    raise ValueError("unadmitted assertion polarity or value")
                values[carried.attribute] = carried
            if trace is not None:
                for assertion in item.assertions:
                    if values.get(assertion.attribute) is assertion:
                        trace.wrote(category.name, index, item.subject, assertion.attribute,
                                    category.attribute(assertion.attribute).kind, "assign", assertion, assertion)
        else:
            values = {a.attribute: a for a in previous.assertions} if previous and not recreating else {}
        named = {a.attribute for a in item.assertions}
        for assertion in () if deleting else item.assertions:
            spec = category.attribute(assertion.attribute)
            old = values.get(assertion.attribute)
            expressed = assertion
            if spec.kind is Kind.SEQUENCE and assertion.polarity is Polarity.ABSENT:
                operation = "assign"
                if old is not None and old.polarity is Polarity.ASSERTED:
                    operation = "remove"
                    assertion = replace(old, value=tuple(value for value in old.value
                                        if not any(values_equal(value, removed) for removed in assertion.value)))
                elif old is not None and old.polarity is Polarity.ABSENT:
                    operation = "absent_union"
                    assertion = replace(assertion, value=tuple(old.value) + tuple(
                        value for value in assertion.value if not any(values_equal(value, kept) for kept in old.value)))
                values[assertion.attribute] = assertion
                if trace is not None:
                    trace.wrote(category.name, index, item.subject, assertion.attribute, spec.kind, operation,
                                expressed, assertion)
                continue
            if old is not None and old.polarity is Polarity.ABSENT:
                old = None
            if old is not None and spec.reject_conflict and not values_equal(old.value, assertion.value):
                first = source_by_attribute[item.subject, assertion.attribute]
                raise CompositionConflict(
                    f"conflicting {assertion.attribute} for {item.device} neighbor {item.peer} "
                    f"in sequences {first} and {item.sources[0]}: {old.value} and {assertion.value}"
                )
            # merged composes onto the earlier value; replaced assigns the expressed one.
            operation = "assign"
            if old is not None and spec.kind == Kind.SET and not replacing:
                operation = "union"
                assertion = replace(assertion, value=frozenset(old.value) | frozenset(assertion.value))
            if old is not None and spec.kind == Kind.MAP and not replacing:
                operation = "slot_merge"
                assertion = replace(assertion, value={**old.value, **assertion.value})
            if old is not None and spec.kind == Kind.SEQUENCE and not replacing:
                operation = "append"
                assertion = replace(assertion, value=tuple(old.value) + tuple(assertion.value))
            values[assertion.attribute] = assertion
            if trace is not None:
                trace.wrote(category.name, index, item.subject, assertion.attribute, spec.kind, operation,
                            expressed, assertion)
            source_by_attribute.setdefault((item.subject, assertion.attribute),
                                           item.sources[0] if item.sources else 0)
        if replacing:
            # replaced resets each attribute it does not name and the module writes, so an
            # earlier expression no longer holds and the attribute takes its platform default.
            for name in _reset(set(values) - named, item.resets):
                del values[name]
                source_by_attribute.pop((item.subject, name), None)
            if trace is not None and not deleting:
                # The trace ends every value this writer's reset reaches, these included,
                # and records the platform default of each, here at the reset, even when a
                # later write replaces it. A deleting write has already ended them all.
                trace.replaced(category.name, index, item.subject,
                               *_default_effects(category, bindings_by_platform.get(item.platform), item, named))
        earlier = None if previous is None or recreating else previous.state
        if deleting:
            state = "deleted"
        elif "overridden" in (item.state, earlier):
            state = "overridden"
        elif replacing or earlier == "replaced":
            state = "replaced"
        elif item.state == "deleted" and earlier is not None:
            # Removing sequence items keeps the earlier writer's semantics; polarity carries the absence.
            state = earlier
        else:
            state = item.state
        # Each replaced expression adds what it reset; a merged one never widens it.
        reached = ([item.resets] if replacing else []) + ([previous.resets] if earlier == "replaced" else [])
        resets = None if state != "replaced" or None in reached else frozenset().union(*reached)
        block = (item.block if replacing and item.block is not None
                 else previous.block if earlier == state == "replaced" else None)
        composed[item.subject] = replace(
            item, assertions=tuple(values.values()),
            sources=(previous.sources if previous else ()) + item.sources, state=state, resets=resets, block=block,
        )
        left = {name: _context_value(a.value) for name, a in values.items()
                if a.polarity is Polarity.ASSERTED and name in category.deletion_context}
        if left and not any(values_equal(left, kept) for kept in history.get(item.subject, ())):
            history.setdefault(item.subject, []).append(left)
    return [composed[key] for key in sorted(composed)]


def _inside_block(subject, expression):
    return subject.device == expression.device and all(
        subject.cell.to_dict().get(name) == expression.cell.to_dict().get(name) for name in expression.block)


def validate_retirements(retirement_audit, intents, obligations, declared_bindings):
    """Check each retired subject against the claims the plan will actually seal."""
    surviving = {(item.category, item.subject): item for item in intents}
    for rewrite in retirement_audit:
        binding = declared_bindings.get((rewrite.category, rewrite.platform))
        for subject in rewrite.retired:
            inside = subject.device == rewrite.device and any(
                all(subject.cell.to_dict().get(name) == cell.to_dict().get(name) for name in dimensions)
                for cell, dimensions in rewrite.blocks)
            if not inside or subject.cell not in rewrite.reached_cells:
                raise RetirementIntegrityError(_retirement_problem(subject, "is outside the rewrite block"))
            fresh = surviving.get((rewrite.category, subject))
            if (fresh is not None and fresh.sources and min(fresh.sources) > rewrite.sequence
                    and fresh.state != "deleted"):
                continue
            if not any(_covers_retirement(rewrite, subject, obligation, binding) for obligation in obligations):
                raise RetirementIntegrityError(_retirement_problem(subject, "has no covering absence obligation"))


def _covers_retirement(rewrite, subject, obligation, binding):
    if obligation.category != rewrite.category or obligation.device != subject.device:
        return False
    named = obligation.expected.get("named") if isinstance(obligation.expected, Mapping) else None
    if not isinstance(named, (tuple, list)) or not all(isinstance(name, str) for name in named):
        return False
    if obligation.kind == "bgp.neighbor.unnamed_absent":
        return subject.key != "" and obligation.cell == subject.cell and subject.key not in named
    vrf = subject.cell.to_dict().get("vrf")
    named_vrfs = {item.cell.to_dict().get("vrf") for item in rewrite.named}
    vrf_removal = (binding is not None and binding.category == rewrite.category and binding.platform == rewrite.platform
                   and any(getattr(adapter, "retirement_vrf_absence", False) is True
                           for adapter in binding.adapters.values()))
    return (vrf_removal and obligation.kind == "bgp.vrf.unnamed_absent"
            and vrf is not None and vrf != "default" and vrf not in named_vrfs and vrf not in named)


def _retirement_problem(subject, reason):
    cell = ", ".join(f"{name}={value}" for name, value in subject.cell.dimensions)
    return f"retired subject on device {subject.device} in cell ({cell}) {reason}"


def _default_effects(category, binding, item, named):
    """The attributes one replacing expression resets, and the platform default of each.

    Every category attribute the reset set reaches counts, whether or not an earlier
    expression wrote it. A default needs a rule for the platform and an admission, as
    in fill_defaults. Only the trace reads this; composed values never do.
    """
    reached = tuple(sorted(name for name in _reset((spec.name for spec in category.attributes), item.resets)
                           if name not in named and name != category.deletion_history))
    admitted = {a.attribute for a in binding.admissions} if binding is not None else set()
    effects = {}
    for spec in category.attributes:
        if spec.name in reached and spec.name in admitted:
            for rule in spec.defaults:
                if rule.platform == item.platform:
                    effects[spec.name] = rule.value
    return reached, effects


def _reset(names, resets):
    return set(names) if resets is None else set(names) & resets


def _absent_subject(category, item):
    return any(category.attribute(a.attribute).kind is Kind.PRESENCE and a.polarity is Polarity.ABSENT
               for a in item.assertions)


def fill_defaults(category, binding, item, *, trace=None):
    if _absent_subject(category, item):
        return item
    if STATE_SEMANTICS[item.state].unnamed_attributes is not Polarity.DEFAULT:
        return item
    assertions = list(item.assertions)
    named = {a.attribute for a in assertions}
    reset = _reset((spec.name for spec in category.attributes), item.resets)
    for spec in category.attributes:
        if spec.name == category.deletion_history:
            continue
        for rule in spec.defaults:
            if rule.platform == item.platform and spec.name not in named and spec.name in reset:
                admission(category, binding, spec.name, platform=item.platform)
                if not rule.justification or not spec.domain(rule.value):
                    raise ValueError("invalid platform default")
                assertions.append(Assertion(spec.name, rule.value, Polarity.DEFAULT))
                if trace is not None:
                    trace.default(category.name, item.subject, spec.name, rule.value)
    return replace(item, assertions=tuple(assertions))


def default_gaps(category, item):
    """Name the attributes a replaced expression left unnamed that no platform default fills.

    Naming the subject asserts its presence, so presence is never a gap. Each name
    becomes unclaimed coverage with reason no_platform_default, never silence.
    """
    if _absent_subject(category, item):
        return ()
    semantics = STATE_SEMANTICS.get(item.state)
    if semantics is None or semantics.unnamed_attributes is not Polarity.DEFAULT:
        return ()
    named = {a.attribute for a in item.assertions}
    reset = _reset((spec.name for spec in category.attributes), item.resets)
    # The deletion history is composed, never expressed, so it is never a gap.
    return tuple(spec.name for spec in category.attributes
                 if spec.kind is not Kind.PRESENCE and spec.name not in named and spec.name in reset
                 and spec.name != category.deletion_history
                 and not any(rule.platform == item.platform for rule in spec.defaults))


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
    if admission.witness and admission.witness not in read.witnesses:
        raise ValueError("point-only platform cannot admit an interval")
    return evidence_ceiling(category.fields, admission.field, witness=admission.witness)


def _takes_baseline(hook):
    try:
        parameters = signature(hook).parameters
    except (TypeError, ValueError):
        return False
    return "baseline" in parameters or any(
        parameter.kind is Parameter.VAR_KEYWORD for parameter in parameters.values())


def scope_members(scope, family, index=None):
    """Place each record using its own readable fields; an unknown placement stays named."""
    return select_members(scope, family, index)[0]


def select_members(scope, family, index=None):
    """The scoped records (or the named UNKNOWN), and the hook's note on what decided them.

    A hook that takes ``baseline`` receives the same cell read before the change, when one
    was taken; it may return a ``ScopeSelection`` whose detail says which source it used.
    """
    records, note = family.records, None
    if scope.selection is not None:
        from ansible_collections.converg.verify.plugins.plugin_utils.categories import get
        hook = get(scope.category).select_scope
        if hook is None:
            raise ValueError("scope selection needs a category selection hook")
        if _takes_baseline(hook):
            before = None if index is None else index.baseline_family(scope.device, scope.category, scope.cell)
            records = hook(scope.selection, family, baseline=before)
        else:
            records = hook(scope.selection, family)
        if isinstance(records, RowOutcome):
            if records.status is not RowStatus.UNKNOWN or records.reason != "scope_undetermined" or not records.detail:
                raise ValueError("scope selection must return named membership uncertainty")
            return records, None
        if isinstance(records, ScopeSelection):
            records, note = records.records, records.detail
        records = tuple(records)
        if any(not any(record is original for original in family.records) for record in records):
            raise ValueError("scope selection returned a record outside its family")
    members = []
    for fact in records:
        if fact.subject.device != scope.device or fact.subject.cell != scope.cell:
            continue
        unknown, excluded = None, False
        for condition in scope.where:
            if condition.field in fact.unreadable or "*" in fact.unreadable:
                unknown = unknown or fact.reason_for(condition.field)
            elif condition.field not in fact.values:
                unknown = unknown or "field_missing"
            else:
                value = fact.values[condition.field]
                if isinstance(condition, FieldContains):
                    holds = (isinstance(value, (list, tuple, set, frozenset))
                             and any(values_equal(condition.member, item) for item in value))
                else:
                    holds = any(values_equal(value, item) for item in condition.accepted) != condition.negated
                if not holds:
                    excluded = True
        if excluded:
            continue
        if unknown:
            return RowOutcome(RowStatus.UNKNOWN, "scope_undetermined",
                              f"{fact.subject.key}: scope membership cannot be determined ({unknown})"), None
        members.append(fact)
    return tuple(members), note


def _noted(note, detail):
    return detail if note is None else f"{note}; {detail}"


def evaluate_set_row(row, family, index=None, *, category=None):
    members, note = select_members(row.scope, family, index)
    if isinstance(members, RowOutcome):
        for fact in family.records:
            placed, placed_note = select_members(row.scope, replace(family, records=(fact,), context=None), index)
            if isinstance(placed, tuple) and placed:
                outcome = evaluate_row(row.for_subject(fact.subject), fact, index, category=category)
                if outcome.status is RowStatus.REFUTED:
                    return replace(outcome, detail=_noted(
                        placed_note, f"{fact.subject.key}: {outcome.detail or outcome.reason}"))
        return members
    if len(members) < row.at_least:
        return RowOutcome(RowStatus.REFUTED, "subject_missing")
    if not members and row.at_least == 0:
        return RowOutcome(RowStatus.PROVEN, detail=_noted(note, row.empty_detail))
    outcomes = [evaluate_row(row.for_subject(fact.subject), fact, index, category=category) for fact in members]
    for status in (RowStatus.REFUTED, RowStatus.UNKNOWN):
        for fact, outcome in zip(members, outcomes):
            if outcome.status is status:
                return replace(outcome, detail=_noted(note, f"{fact.subject.key}: {outcome.detail or outcome.reason}"))
    return RowOutcome(RowStatus.PROVEN, detail=_noted(note, "; ".join(
        f"{fact.subject.key}: {outcome.detail or 'holds'}" for fact, outcome in zip(members, outcomes))))


def evaluate_row(row, fact, index=None, *, category=None):
    """Evaluate a sealed expectation within its subject and evidence ceiling.

    A row that reads another family (evidence or a derived expectation) needs the fact
    index; every other row never touches it.
    """
    if joint(row):
        return _evaluate_joint(row, fact, index, category)
    if row.polarity not in {Polarity.ASSERTED, Polarity.DEFAULT, Polarity.ABSENT}:
        raise ValueError("unadmitted row polarity")
    if fact is None:
        if row.polarity is Polarity.ABSENT:
            return RowOutcome(RowStatus.PROVEN, detail="absent from the enumerating read")
        return RowOutcome(RowStatus.REFUTED, "subject_missing")
    if row.subject != fact.subject:
        raise ValueError("fact belongs to a different subject or cell")
    ceiling = evidence_ceiling(fact.fields, row.field, witness=row.witness)
    levels = {"point": 0, "points": 1, "interval": 2}
    if row.ceiling not in levels or levels[row.ceiling] > levels[ceiling]:
        raise ValueError("row exceeds its field role evidence ceiling")
    if row.polarity is Polarity.ABSENT and row.field == "present":
        return RowOutcome(RowStatus.REFUTED, "value_differs")
    if row.field != "present" and (row.field in fact.unreadable or "*" in fact.unreadable):
        return RowOutcome(RowStatus.UNKNOWN, fact.reason_for(row.field), terminal=row.field in fact.terminal)
    if row.field not in fact.values:
        if not fact.field(row.field).optional:
            raise ValueError("required fact field is missing")
        return RowOutcome(RowStatus.UNKNOWN, "field_missing")
    if row.polarity is Polarity.ABSENT:
        if not isinstance(fact.values[row.field], (list, tuple)) or not isinstance(row.expected, Equals):
            raise ValueError("absence is a presence or sequence claim")
        return _comparison(not any(_item_matches(row.expected.value, item, False, fact)
                                   for item in fact.values[row.field]))
    return evaluate_expectation(row.expected, fact.values[row.field], fact)


_LEVELS = {"point": 0, "points": 1, "interval": 2}


def reference_records(ref, subject, index):
    """The referenced family, and the records a reference names for one evaluated subject.

    Returns ``(outcome, family, records)``: an UNKNOWN outcome when the family is absent,
    errored or not enumerated; otherwise ``records`` is the one named record (or empty
    when it is missing), or every record of the cell for ``"*"``.
    """
    family = index.family(ref.device, ref.category, ref.cell)
    if family is None or not family.enumerated:
        return (RowOutcome(RowStatus.UNKNOWN, "reference_unavailable",
                           f"no complete {ref.category} facts on {ref.device}"), None, ())
    if ref.key == "*":
        return None, family, tuple(fact for fact in family.records
                                   if fact.subject.device == ref.device and fact.subject.cell == ref.cell)
    from ansible_collections.converg.verify.plugins.plugin_utils.contract import SubjectKey

    found = family.get(SubjectKey(ref.device, ref.cell, subject.key if ref.key is None else ref.key))
    return None, family, (() if found is None else (found,))


def _field_value(fact, name):
    """One readable field of one record, or the UNKNOWN that stops the comparison."""
    if name != "present" and (name in fact.unreadable or "*" in fact.unreadable):
        return RowOutcome(RowStatus.UNKNOWN, fact.reason_for(name), terminal=name in fact.terminal)
    if name not in fact.values:
        if not fact.field(name).optional:
            raise ValueError("required fact field is missing")
        return RowOutcome(RowStatus.UNKNOWN, "field_missing")
    return fact.values[name]


def _reference_value(ref, subject, index):
    """Resolve one reference to ``(outcome, value, record)``; a missing record is ``subject_missing``."""
    outcome, _family, records = reference_records(ref, subject, index)
    if outcome is not None:
        return outcome, None, None
    if ref.key == "*":
        values = []
        for fact in records:
            value = _field_value(fact, ref.field)
            if isinstance(value, RowOutcome):
                return value, None, None
            values.append(value)
        return None, tuple(sorted(values, key=lambda value: (type(value).__name__, repr(value)))), None
    if not records:
        return RowOutcome(RowStatus.REFUTED, "subject_missing",
                          f"no {ref.category} record {subject.key if ref.key is None else ref.key} "
                          f"on {ref.device}"), None, None
    value = _field_value(records[0], ref.field)
    if isinstance(value, RowOutcome):
        return value, None, records[0]
    return None, value, records[0]


def derive_expectation(expected, subject, index, category):
    """Call the category function on the referenced values; it must return a plain expectation."""
    function = None if category is None else category.functions.get(expected.function)
    if function is None:
        raise ValueError(f"derived expectation names no declared function {expected.function!r}")
    values = []
    for ref in expected.inputs:
        outcome, value, _record = _reference_value(ref, subject, index)
        if outcome is not None:
            return outcome
        values.append(value)
    result = function(*values)
    if not isinstance(result, PLAIN_EXPECTATIONS):
        # A ValueError on purpose: the verdict reports it as INTEGRITY_FAILED.
        raise ValueError(f"derived function {expected.function!r} did not return a plain expectation")  # noqa: TRY004
    return result


def _evaluate_joint(row, fact, index, category):
    """A row whose value or expectation comes from another family; never above points."""
    if index is None:
        raise ValueError("a row that reads another family needs the fact index")
    if row.polarity not in {Polarity.ASSERTED, Polarity.DEFAULT, Polarity.ABSENT}:
        raise ValueError("unadmitted row polarity")
    if row.ceiling not in _LEVELS or row.ceiling == "interval":
        raise ValueError("a row that reads another family cannot license an interval")
    if fact is None:
        if row.polarity is Polarity.ABSENT:
            return RowOutcome(RowStatus.PROVEN, detail="absent from the enumerating read")
        return RowOutcome(RowStatus.REFUTED, "subject_missing")
    if row.subject != fact.subject:
        raise ValueError("fact belongs to a different subject or cell")
    expected = row.expected
    if isinstance(expected, Derived):
        expected = derive_expectation(expected, row.subject, index, category)
        if isinstance(expected, RowOutcome):
            return expected
    if row.evidence is None:
        ceiling = evidence_ceiling(fact.fields, row.field, witness=row.witness)
        carrier, name = fact, row.field
    else:
        from ansible_collections.converg.verify.plugins.plugin_utils.categories import get

        ref = row.evidence
        ceiling = evidence_ceiling(get(ref.category).fields, ref.field, witness=row.witness)
        if _LEVELS[row.ceiling] > _LEVELS[ceiling]:
            raise ValueError("row exceeds its field role evidence ceiling")
        outcome, value, carrier = _reference_value(ref, row.subject, index)
        if outcome is not None and outcome.reason == "subject_missing" and row.polarity is Polarity.ABSENT:
            return RowOutcome(RowStatus.PROVEN, detail=f"absent from the {ref.category} read on {ref.device}")
        if outcome is not None:
            return outcome
        if carrier is None:
            # Every record of the referenced cell, as one sorted sequence.
            return _joint_compare(row, expected, value, None)
        name = ref.field
    if _LEVELS[row.ceiling] > _LEVELS[ceiling]:
        raise ValueError("row exceeds its field role evidence ceiling")
    if row.polarity is Polarity.ABSENT and name == "present":
        return RowOutcome(RowStatus.REFUTED, "value_differs")
    value = _field_value(carrier, name)
    if isinstance(value, RowOutcome):
        return value
    return _joint_compare(row, expected, value, carrier)


def _joint_compare(row, expected, value, carrier):
    if row.polarity is Polarity.ABSENT:
        if not isinstance(value, (list, tuple)) or not isinstance(expected, Equals):
            raise ValueError("absence is a presence or sequence claim")
        return _comparison(not any(_item_matches(expected.value, item, False, carrier) for item in value))
    return evaluate_expectation(expected, value, carrier)


def absence_references(row, fact, index):
    """The references whose missing record or whole population an absence outcome rests on."""
    if not joint(row) or fact is None:
        return ()
    found = []
    for ref in ((row.evidence,) if row.evidence is not None else ()) + (
            row.expected.inputs if isinstance(row.expected, Derived) else ()):
        outcome, _family, records = reference_records(ref, row.subject, index)
        if outcome is None and (ref.key == "*" or not records):
            found.append(ref)
    return tuple(found)


def _comparison(holds):
    return RowOutcome(RowStatus.PROVEN) if holds else RowOutcome(RowStatus.REFUTED, "value_differs")


def evaluate_expectation(expected, actual, fact=None):
    """Evaluate a sealed predicate, retaining unknowns and the selected alternative."""
    if isinstance(expected, Conditional):
        for number, (condition, alternative) in enumerate(expected.alternatives):
            if condition is not None:
                if fact is not None and (condition.field in fact.unreadable or "*" in fact.unreadable):
                    return RowOutcome(RowStatus.UNKNOWN, fact.reason_for(condition.field))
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
        return _condition_unmet(expected, fact)
    if isinstance(expected, AtLeast):
        return _comparison(type(actual) is int and actual >= expected.value)  # pylint: disable=unidiomatic-typecheck
    if isinstance(expected, Equals):
        return _comparison(values_equal(actual, expected.value))
    if isinstance(expected, OneOf):
        return _comparison(any(values_equal(actual, value) for value in expected.values))
    if isinstance(expected, SubsetOf):
        return _comparison(isinstance(actual, (tuple, list)) and all(
            any(values_equal(found, allowed) for allowed in expected.items) for found in actual))
    if isinstance(expected, OrderedEquals):
        return _comparison(isinstance(actual, (tuple, list)) and len(actual) == len(expected.items) and all(
            evaluate_expectation(Equals(value), found, fact).status is RowStatus.PROVEN
            for value, found in zip(expected.items, actual)))
    if isinstance(expected, OrderedSubsequence):
        return _subsequence(expected, actual, fact)
    raise ValueError("unknown expectation")


def _condition_unmet(expected, fact):
    """No alternative applies. When every condition reads a configuration value the record
    holds, no later read can change that, so the UNKNOWN is terminal and names the values."""
    names = list(dict.fromkeys(condition.field for condition, _expectation in expected.alternatives if condition is not None))
    if fact is None or not names or any(
            name not in fact.values or fact.field(name).role is not Role.CONFIG for name in names):
        return RowOutcome(RowStatus.UNKNOWN, "condition_unmet")
    observed = ", ".join(f"{name}: {fact.values[name]}" for name in names)
    return RowOutcome(RowStatus.UNKNOWN, "condition_unmet", observed, terminal=True)


def _item_matches(item, found, partial, fact, *, ignore=frozenset()):
    """Match one expressed item against one observed entry, value by value and type-strict.

    A mapping item matches on every key it carries; without partial the entry must
    carry exactly those keys. ``ignore`` drops keys from both sides.
    """
    if not isinstance(item, Mapping):
        return evaluate_expectation(Equals(item), found, fact).status is RowStatus.PROVEN
    if not isinstance(found, Mapping):
        return False
    keys = set(item) - ignore
    if not partial and keys != set(found) - ignore:
        return False
    return all(any(values_equal(key, other) and values_equal(item[key], value)
                   for other, value in found.items()) for key in keys)


def _positions(expected, actual, fact, *, ignore=frozenset()):
    """Greedy leftmost match positions of the expressed items, or None."""
    positions, start = [], 0
    for item in expected.items:
        position = next((index for index in range(start, len(actual))
                         if _item_matches(item, actual[index], expected.partial, fact, ignore=ignore)),
                        None)
        if position is None:
            return None
        positions.append(position)
        start = position + 1
    return positions


def _subsequence(expected, actual, fact):
    if not isinstance(actual, (tuple, list)):
        return _comparison(False)
    positions = _positions(expected, actual, fact)
    if positions is None:
        # seq is compared whenever an item carries it; say so when only seq kept the match out.
        if (any(isinstance(item, Mapping) and "seq" in item for item in expected.items)
                and _positions(expected, actual, fact, ignore=frozenset({"seq"})) is not None):
            return RowOutcome(RowStatus.REFUTED, "value_differs",
                              "resequenced: the expressed entries are present in order "
                              "under different sequence numbers")
        return _comparison(False)
    notes, previous = [], -1
    for number, position in enumerate(positions, 1):
        shadow = list(range(previous + 1, position))
        if shadow:
            where = ", ".join(str(index + 1) for index in shadow)
            notes.append(f"{len(shadow)} {'entry' if len(shadow) == 1 else 'entries'} not expressed "
                         f"by the transcript precede{'s' if len(shadow) == 1 else ''} expressed "
                         f"entry {number} (device positions {where})")
        if expected.partial:
            extra = sorted(set(actual[position]) - set(expected.items[number - 1]))
            if extra:
                notes.append(f"expressed entry {number} matched a device entry with extra keys "
                             f"{', '.join(map(str, extra))}")
        previous = position
    return RowOutcome(RowStatus.PROVEN, detail="; ".join(notes) or None)


def _expectation_text(expected):
    if isinstance(expected, AtLeast):
        return f"at least {expected.value}"
    if isinstance(expected, Equals):
        return f"equals {expected.value!r}"
    if isinstance(expected, OneOf):
        return f"one of {sorted(expected.values, key=repr)!r}"
    if isinstance(expected, SubsetOf):
        return f"subset of {expected.items!r}"
    if isinstance(expected, OrderedEquals):
        return f"ordered equals {expected.items!r}"
    if isinstance(expected, OrderedSubsequence):
        partial = " (partial)" if expected.partial else ""
        return f"ordered subsequence{partial} {expected.items!r}"
    if isinstance(expected, Derived):
        return f"derived {expected.function}"
    return "conditional alternative"


def preservation_population(facts, named_subjects):
    return [fact for fact in facts if fact.subject not in set(named_subjects)]


def witness_bounds(source, fact, skew):
    from ansible_collections.converg.verify.plugins.plugin_utils.age import CLOCK_SKEW_BOUND_SECONDS
    from ansible_collections.converg.verify.plugins.plugin_utils.timing import finite_nonnegative

    age = fact.values.get(source.name)
    if not isinstance(age, Mapping) or age.get("certified") is not True:
        return None
    if source.entry_for(age, fact.values) is None:
        return None
    if not finite_nonnegative(skew) or skew < CLOCK_SKEW_BOUND_SECONDS:
        return None
    margin = age["granularity_seconds"] + 2 * skew
    width = age.get("anchor_uncertainty_seconds", 0)
    if not finite_nonnegative(width):
        return None
    return age["seconds"] - margin, age["seconds"] + width + margin


def anchor_epochs(family, source, clock, clock_bracket, witness_bracket):
    """Age at the witness read's instant, from the device clock read in the same round.

    The device elapsed between the clock instant and the witness instant lies in
    [witness_start - clock_end, witness_end - clock_start] on the controller's monotonic
    clock. seconds is the low edge; anchor_uncertainty_seconds is the width, the sum of
    both read brackets. No controller instant is ever subtracted from a device epoch.
    """
    from ansible_collections.converg.verify.plugins.plugin_utils.timing import finite_nonnegative

    utc = clock.get("utc_time") if isinstance(clock, Mapping) else None
    if not finite_nonnegative(utc):
        return family
    low_elapsed = witness_bracket["read_started_monotonic"] - clock_bracket["read_ended_monotonic"]
    width = ((witness_bracket["read_ended_monotonic"] - witness_bracket["read_started_monotonic"])
             + (clock_bracket["read_ended_monotonic"] - clock_bracket["read_started_monotonic"]))
    grain = min((entry.grain for entry in source.certified), default=1)
    records = []
    for fact in family.records:
        age = fact.values.get(source.name)
        epoch = age.get("transition_epoch") if isinstance(age, Mapping) else None
        if not isinstance(age, Mapping) or age.get("basis") != source.basis or not finite_nonnegative(epoch):
            records.append(fact)
            continue
        anchored = {**age, "seconds": utc - epoch + low_elapsed, "granularity_seconds": grain,
                    "anchor_uncertainty_seconds": width,
                    "anchor": {"read_id": source.anchor_read, "utc_time": utc,
                               "read_timing": dict(clock_bracket)}}
        anchored["certified"] = source.entry_for(anchored, fact.values) is not None
        records.append(replace(fact, values={**fact.values, source.name: anchored}))
    return replace(family, records=tuple(records))


def witness_vacuous(source, fact):
    age = fact.values.get(source.name)
    return (source.vacuous is not None and isinstance(age, Mapping)
            and age.get("semantics") == source.vacuous)


def preservation_outcome(spec, source, fact, skew, shortest, longest, drift=CLOCK_DRIFT_BOUND_PPM):
    if spec.health.unreadable_fields(fact) or source is None or spec.witness is None:
        return "UNKNOWN", None
    if witness_vacuous(source, fact):
        return "UNKNOWN", None
    evidence_ceiling(fact.fields, spec.health.field, witness=spec.witness)
    bounds = witness_bounds(source, fact, skew)
    if bounds is None:
        return "UNKNOWN", None
    from ansible_collections.converg.verify.plugins.plugin_utils.timing import finite_nonnegative

    if not finite_nonnegative(drift) or drift < CLOCK_DRIFT_BOUND_PPM:
        return "UNKNOWN", None
    low, high = bounds
    low -= drift * 1e-6 * longest
    healthy = spec.health.holds(fact)
    if not source.resets_on_leaving:
        if high < shortest:
            return ("REESTABLISHED" if healthy else "REFUTED"), bounds
        return "UNKNOWN", None
    status = ("PRESERVED" if low >= longest else
              ("REESTABLISHED" if healthy else "REFUTED") if high < shortest else "UNKNOWN")
    return status, bounds


def validate_assertions(category, binding, item):
    if binding is None:
        raise ReadUnavailableError(
            f"uncertified read cell or platform: {item.platform}, {item.cell!r}")
    if not binding.covers(item.cell):
        raise ReadUnavailableError(
            f"uncertified read cell or platform: {item.platform}, {item.cell!r}")
    _admitted_state(category, item.state, [a.attribute for a in item.assertions])
    for assertion in item.assertions:
        spec = category.attribute(assertion.attribute)
        admission(category, binding, spec.name, platform=item.platform)
        if not spec.domain(assertion.value):
            raise ValueError("invalid assertion value")
        if assertion.polarity == Polarity.DEFAULT:
            if not any(rule.platform == item.platform and values_equal(rule.value, assertion.value)
                       for rule in spec.defaults):
                raise ValueError("unlicensed default assertion")
        elif assertion.polarity is Polarity.ABSENT:
            if spec.kind not in {Kind.PRESENCE, Kind.SEQUENCE}:
                raise ValueError("absence is a presence or sequence claim")
        elif assertion.polarity is not Polarity.ASSERTED:
            raise ValueError("unadmitted assertion polarity")


def _accepted(expected, fact):
    """The value set selected on this fact, with the evaluator's first-match rule."""
    from ansible_collections.converg.verify.plugins.plugin_utils.contract import (
        Conditional,
        Equals,
        OneOf,
    )

    if isinstance(expected, Conditional):
        for condition, alternative in expected.alternatives:
            if condition is None:
                return _accepted(alternative, fact)
            if condition.field in fact.unreadable or "*" in fact.unreadable:
                return ()
            if condition.field in fact.values and evaluate_expectation(
                    OneOf(condition.accepted), fact.values[condition.field], fact).status is RowStatus.PROVEN:
                return _accepted(alternative, fact)
        return ()
    if isinstance(expected, Equals):
        return (expected.value,)
    return tuple(expected.values) if isinstance(expected, OneOf) else ()


def _incarnation(source, first, last, index, obligation, number, policy, before=None, after=None):
    if source is None:
        return "undecidable"
    low = witness_bounds(source, first, policy.clock_skew_bound_seconds)
    high = witness_bounds(source, last, policy.clock_skew_bound_seconds)
    if low is None or high is None:
        return "undecidable"
    before = index.witness_bracket(obligation, source.name, number - 1) if before is None else before
    after = index.witness_bracket(obligation, source.name, number) if after is None else after
    if not before or not after:
        return "undecidable"
    start0, end0 = before["read_started_monotonic"], before["read_ended_monotonic"]
    start1, end1 = after["read_started_monotonic"], after["read_ended_monotonic"]
    overlap = max(start0 - low[1], start1 - high[1]) <= min(end0 - low[0], end1 - high[0])
    if high[0] > end1 - start0 and overlap:
        return "same"
    if start1 - high[1] > end0 or not overlap:
        return "rebirth"
    return "undecidable"


def _pair(row, first, last, obligation, index, policy, number, *, before=None, after=None):
    """Counters refute without a witness; only a witnessed still pair can link."""
    if first is None or last is None:
        return "unlinked", {}
    source = index.witness_source(obligation, row.witness)
    incarnation = _incarnation(source, first, last, index, obligation, number, policy, before, after)
    label = (f"{row.subject.key} between the baseline and round 0" if number == 0 and before is not None
             else f"{row.subject.key} between rounds {number - 1} and {number}")
    if incarnation == "rebirth":
        return "refuted", {"STATE_MISMATCH": f"{label}: the record was rebuilt"}
    counters = [field.name for field in first.fields
                if field.role is Role.COUNTER and field.refutes_stability]
    result, failures = "still", {}
    for name in counters:
        old, new = first.values.get(name), last.values.get(name)
        if (name in first.unreadable or name in last.unreadable
                or "*" in first.unreadable or "*" in last.unreadable
                or not all(isinstance(value, int) and not isinstance(value, bool) for value in (old, new))):
            result = "unlinked"
            continue
        delta = new - old
        if delta > 0:
            if len(_accepted(row.expected, last)) == 1:
                return "refuted", {"STATE_MISMATCH": f"{label} / {name}: counter increased by {delta}"}
            result = "inconclusive"
        elif delta < 0:
            if incarnation == "same":
                result = "clear"
            else:
                result = "unknown"
                failures["EVIDENCE_UNAVAILABLE"] = (
                    f"{label} / {name}: counter_reset; the counter fell from {old} to {new}; "
                    "the record may have been rebuilt or the counter cleared, and no witness tells which")
    if failures:
        return "unknown", failures
    if result == "still" and incarnation != "same":
        result = "unlinked"
    return result, {}


def _member_rows(rows, family, index=None):
    concrete = []
    for row in rows:
        if isinstance(row, SetRow):
            members = scope_members(row.scope, family, index)
            if isinstance(members, RowOutcome):
                return None
            concrete.extend(row.for_subject(fact.subject) for fact in members)
        else:
            concrete.append(row)
    return tuple(concrete)


def _record_chain(row, obligation, index, policy, *, details=False, require_health=True):
    history = index.history(obligation)
    start = len(history) - 1
    for number in range(len(history) - 1, 0, -1):
        before, after = (history[n].family for n in (number - 1, number))
        if before is None or after is None:
            break
        earlier, later = (_member_rows((row,), family, index) for family in (before, after))
        if earlier is None or later is None:
            break
        if {member.subject for member in earlier} != {member.subject for member in later}:
            break
        linked = True
        for member in later:
            first, last = before.get(member.subject), after.get(member.subject)
            status, _failures = _pair(member, first, last, obligation, index, policy, number)
            if (status != "still" or require_health and (
                    evaluate_row(member, first, index).status is not RowStatus.PROVEN
                    or evaluate_row(member, last, index).status is not RowStatus.PROVEN)):
                linked = False
                break
        if not linked:
            break
        start = number - 1
    refuted = {}
    baseline = index.baseline(obligation)
    if baseline is not None and baseline.family is not None and history:
        prior = baseline.family
        all_linked = True
        for number, entry in enumerate(history):
            following = entry.family
            earlier = _member_rows((row,), prior, index) if prior is not None else None
            later = _member_rows((row,), following, index) if following is not None else None
            if earlier is None or later is None or {m.subject for m in earlier} != {m.subject for m in later}:
                all_linked = False
            else:
                for member in later:
                    first_fact, last_fact = prior.get(member.subject), following.get(member.subject)
                    before = index.baseline_bracket(obligation, member.witness) if number == 0 else None
                    status, failures = _pair(member, first_fact, last_fact, obligation, index, policy, number,
                                             before=before)
                    if status == "refuted":
                        refuted.update(failures)
                    if (status != "still" or require_health and (
                            evaluate_row(member, first_fact, index).status is not RowStatus.PROVEN
                            or evaluate_row(member, last_fact, index).status is not RowStatus.PROVEN)):
                        all_linked = False
            prior = following
        if all_linked:
            start = -1
    first = index.witness_bracket(obligation, row.witness, start)
    if start == -1:
        first = index.baseline_bracket(obligation, row.witness)
    last = index.witness_bracket(obligation, row.witness, -1)
    span = max(0, last["read_started_monotonic"] - first["read_ended_monotonic"]) if first and last else 0
    return (start, span, refuted) if details else (start, span)
