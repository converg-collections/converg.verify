from dataclasses import replace

import pytest
from ansible_collections.converg.verify.plugins.plugin_utils import contract as c
from ansible_collections.converg.verify.plugins.plugin_utils import engine


def declaration():
    boolean = lambda value: type(value) is bool
    fields = (c.FactField("configured", c.Role.CONFIG, boolean),
              c.FactField("healthy", c.Role.STATE, boolean),
              c.FactField("age", c.Role.WITNESS, lambda value: type(value) is int),
              c.FactField("far_end", c.Role.STATE, boolean, optional=True),
              c.FactField("count", c.Role.COUNTER, lambda value: True, optional=True))
    attributes = (c.Attribute("enabled", c.Kind.SCALAR, boolean, "boolean"),
                  c.Attribute("members", c.Kind.SET, lambda v: isinstance(v, frozenset), "set"),
                  c.Attribute("present", c.Kind.PRESENCE, boolean, "boolean"))
    return c.Category(
        name="probe", cells=("partition",), attributes=attributes, fields=fields,
        kinds=(c.ClaimKind("probe.configured", ("probe.read",)),),
        omega=lambda assertions: (), rows=lambda obligation: (), decode=lambda value: (),
        describe=lambda cell: "probe subjects", key_domain=lambda key: isinstance(key, str) and bool(key),
        preservation=c.PreservationSpec(c.Health("healthy", c.Equals(True)),
                                        "age",
                                        lambda cell, count: "probe subjects present at read"),
        creatable=True,
    )


def probe_binding():
    cell = c.Cell((("partition", "one"),))
    return c.Binding(
        "probe", "platform", (c.Read("probe.read", cell, "show probe", lambda raw: {}, True, ("age",), enumerates=True),),
        tuple(c.Admission(a.name, "configured", "Sigma-probe", "negative.txt",
                          "show probe / configured") for a in declaration().attributes), {}, witnesses=(probe_source(),),
    )


def subject(partition="one"):
    return c.SubjectKey("device", c.Cell((("partition", partition),)), "key")


def row(**changes):
    return replace(c.Row(subject(), "configured", c.Equals(True), c.Polarity.ASSERTED,
                         "point", "point", "show probe / configured"), **changes)


def fact(**changes):
    return c.FactRecord(subject(), declaration().fields,
                        {"configured": True, "healthy": True, "age": 100, **changes})


def test_state_table_admits_deletion_and_override():
    assert c.STATE_SEMANTICS["replaced"].unnamed_attributes == c.Polarity.DEFAULT
    assert c.STATE_SEMANTICS["overridden"].unnamed_subjects == c.Polarity.ABSENT
    assert c.STATE_SEMANTICS["overridden"].needs_domain_witness
    assert c.STATE_SEMANTICS["deleted"].named == c.Polarity.ABSENT
    for state in ("merged", "replaced", "overridden"):
        assert c.STATE_SEMANTICS[state].admitted_kinds == frozenset(c.Kind)
        item = engine.assert_named(declaration(), probe_binding(), subject(),
                                   {"enabled": True, "members": frozenset({"a"})}, state)
        assert item.state == state
    deleted = engine.assert_named(declaration(), probe_binding(), subject(), {"present": True}, "deleted")
    assert deleted.assertions[0].polarity is c.Polarity.ABSENT
    for state in ("unknown",):
        with pytest.raises(ValueError, match="not admitted"):
            engine.assert_named(declaration(), probe_binding(), subject(), {"enabled": True}, state)
        with pytest.raises(ValueError, match="not admitted"):
            engine.assert_named(declaration(), probe_binding(), subject(), {}, state)


def test_subject_cell_and_attribute_composition():
    category = declaration()
    items = [engine.assert_named(category, probe_binding(), key, values, sources=(index,))
             for index, key, values in (
                 (1, subject(), {"enabled": False, "members": frozenset({"a"})}),
                 (2, subject(), {"members": frozenset({"b"})}),
                 (3, subject("two"), {"enabled": True}))]
    result = engine.compose(category, items, {"platform": probe_binding()})
    assert len(result) == 2
    assert result[0].enabled is False
    assert result[0].members == frozenset({"a", "b"})
    assert result[0].sources == (1, 2)
    assert c.SubjectKey.from_dict(subject().to_dict()) == subject()


def test_attribute_admission_domain_and_presence_guards():
    category = declaration()
    for values in ({"unknown": True}, {"enabled": "yes"}):
        with pytest.raises(ValueError):
            engine.assert_named(category, probe_binding(), subject(), values)
    with pytest.raises(ValueError, match="cannot be created"):
        engine.assert_named(replace(category, creatable=False), probe_binding(), subject(), {"present": True})
    with pytest.raises(ValueError, match="unadmitted"):
        engine.assert_named(category, replace(probe_binding(), platform="other", admissions=()),
                            subject(), {"enabled": True})


def test_default_fill_is_platform_scoped_and_does_not_override_expression():
    category = declaration()
    attr = replace(category.attributes[0], defaults=(c.DefaultFill("platform", True, "Sigma-default"),))
    category = replace(category, attributes=(attr,))
    empty = engine.assert_named(category, probe_binding(), subject(), {}, state="replaced")
    assert not engine.fill_defaults(category, probe_binding(), replace(empty, state="merged")).assertions
    filled = engine.fill_defaults(category, probe_binding(), empty)
    assert filled.enabled is True
    assert filled.assertions[0].polarity == c.Polarity.DEFAULT
    explicit = engine.assert_named(category, probe_binding(), subject(), {"enabled": False}, state="replaced")
    assert engine.fill_defaults(category, probe_binding(), explicit).enabled is False
    assert not engine.fill_defaults(category, probe_binding(), replace(empty, platform="other")).assertions


def test_row_roles_subject_expectation_and_missing_evidence():
    assert engine.evaluate_row(row(), fact()).status is c.RowStatus.PROVEN
    assert engine.evaluate_row(row(), fact(configured=False)).status is c.RowStatus.REFUTED
    assert engine.evaluate_row(row(), None) == c.RowOutcome(c.RowStatus.REFUTED, "subject_missing")
    for change in ({"ceiling": "interval"}, {"subject": subject("two")},
                   {"polarity": c.Polarity.ABSENT}, {"polarity": "unknown"},
                   {"expected": "guess"}):
        with pytest.raises((ValueError, KeyError)):
            engine.evaluate_row(row(**change), fact())
    assert engine.evaluate_row(row(field="far_end"), fact()) == c.RowOutcome(c.RowStatus.UNKNOWN, "field_missing")
    assert engine.evaluate_row(row(field="healthy", ceiling="interval", witness="age"), fact()).status is c.RowStatus.PROVEN
    with pytest.raises(ValueError):
        engine.evaluate_row(row(field="healthy", ceiling="interval", witness="configured"), fact())


def test_fact_schema_and_admission_evidence():
    with pytest.raises(ValueError, match="untyped"):
        fact(secret="not a fact")
    with pytest.raises(ValueError, match="invalid fact"):
        fact(healthy="yes")
    category = declaration()
    admission = probe_binding().admissions[0]
    assert engine.validate_admission(category, probe_binding(), admission) == "point"
    for field in ("justification", "negative_fixture", "human_read"):
        with pytest.raises(ValueError):
            engine.validate_admission(category, probe_binding(), replace(admission, **{field: ""}))
    with pytest.raises(ValueError):
        engine.validate_admission(category,
                                  replace(probe_binding(), reads=(replace(
                                      probe_binding().reads[0], certified=False),)),
                                  admission)


def test_preservation_uses_health_witness_and_full_subject_keys():
    category = declaration()
    source = probe_source()
    record = fact()
    assert engine.preservation_population([record], {subject("two")}) == [record]
    assert engine.preservation_population([fact()], {subject()}) == []
    assert engine.preservation_outcome(category.preservation, source, age_fact(), 1, 20, 25)[0] == "PRESERVED"
    assert engine.preservation_outcome(category.preservation, source, age_fact(), 1, 104, 105)[0] == "REESTABLISHED"
    assert engine.preservation_outcome(category.preservation, source, age_fact(healthy=False), 1, 104, 105)[0] == "REFUTED"
    assert engine.preservation_outcome(category.preservation, source, age_fact(), 1, 95, 100)[0] == "UNKNOWN"
    assert engine.preservation_outcome(category.preservation, None, age_fact(),
                                       1, 20, 25) == ("UNKNOWN", None)


def probe_source():
    return c.WitnessSource("age", c.WitnessKind.DURATION, "probe_duration", resets_on_leaving=True, certified=(
        c.Certified(1, 0, 86400, None, "duration"),))


def duration(seconds):
    return {"seconds": seconds, "granularity_seconds": 1, "basis": "probe_duration",
            "semantics": "duration", "certified": True}


def age_fact(healthy=True):
    from types import SimpleNamespace
    return SimpleNamespace(values={"healthy": healthy, "age": duration(100)}, fields=declaration().fields,
                           unreadable=frozenset())

def test_integer_lower_bound_survives_roundtrip_and_rejects_booleans():
    bound = c.expectation_from_dict(c.AtLeast(2).to_dict())
    for actual in (2, 3):
        assert engine.evaluate_expectation(bound, actual).status is c.RowStatus.PROVEN
    for actual in (1, True, 2.0):
        assert engine.evaluate_expectation(bound, actual).status is c.RowStatus.REFUTED
    with pytest.raises(ValueError, match="integer lower bound"):
        c.expectation_from_dict({"kind": "at_least", "value": True})
