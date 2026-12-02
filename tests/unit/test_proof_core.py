# SPDX-License-Identifier: GPL-3.0-or-later
"""The composition trace records each contribution's fate where the merge rules act.

These cases use hand-made expressions on a probe category with every attribute kind.
The real VRF cases are in test_vrf_leaf_rule.py.
"""
from dataclasses import replace
from types import SimpleNamespace

import pytest
from ansible_collections.converg.verify.plugins.plugin_utils import adapters, engine, proof
from ansible_collections.converg.verify.plugins.plugin_utils import contract as c
from test_contract import subject
from test_replaced_state import probe_binding_for, probe_category

CATEGORY = probe_category()
BINDING = probe_binding_for(CATEGORY, platform="platform")


def run(*expressions):
    """Compose (sequence, state, values, key, block) expressions with a fresh trace."""
    trace = proof.CompositionTrace()
    items = []
    for index, (sequence, state, values, key, block) in enumerate(expressions):
        item = engine.assert_named(CATEGORY, BINDING, replace(subject(), key=key), values, state, block=block)
        item = replace(item, sources=(sequence,))
        trace.expression(CATEGORY, index, sequence=sequence, action="probe", ordinal=index,
                         entry=f"config[{index}]", item=item)
        items.append(item)
    audit = []
    composed = engine.compose(CATEGORY, items, {BINDING.platform: BINDING}, retirement_audit=audit, trace=trace)
    untraced = engine.compose(CATEGORY, items, {BINDING.platform: BINDING})
    # The trace never changes the composed result.
    assert composed == untraced
    return trace


def fate(trace, index, attribute, component=None):
    """The (outcome, cause sequence) of one contribution of expression `index`."""
    record = next(item for item in trace.contributions.values()
                  if item["expression"].endswith(f".{index}") and item["attribute"] == attribute
                  and item["component"] == component)
    result = trace.fates()[record["id"]]
    cause = trace.expressions[result["cause"]]["sequence"] if result["cause"] else None
    return result["outcome"], cause


def merged(sequence, key="key", **values):
    return (sequence, "merged", values, key, None)


def replaced(sequence, key="key", block=None, **values):
    return (sequence, "replaced", values, key, block)


def test_scalar_overwrite_supersedes_and_equal_write_coalesces():
    trace = run(merged(1, mtu=1500), merged(2, mtu=9000))
    assert fate(trace, 0, "mtu") == ("superseded", 2)
    assert fate(trace, 1, "mtu") == ("live", None)
    trace = run(merged(1, mtu=1500), merged(2, mtu=1500))
    assert fate(trace, 0, "mtu") == ("coalesced", None)
    assert fate(trace, 1, "mtu") == ("coalesced", None)


def test_map_slot_overwrite_ends_only_that_slot():
    trace = run(merged(1, settings={"a": 1, "b": 2}), merged(2, settings={"a": 3}))
    assert fate(trace, 0, "settings", {"slot": "a"}) == ("superseded", 2)
    assert fate(trace, 0, "settings", {"slot": "b"}) == ("live", None)
    assert fate(trace, 1, "settings", {"slot": "a"}) == ("live", None)


def test_set_member_survives_a_union_and_exactness_does_not():
    trace = run(replaced(1, members=frozenset({"x"})), merged(2, members=frozenset({"y"})))
    assert fate(trace, 0, "members", {"member": "x"}) == ("live", None)
    assert fate(trace, 0, "members", {"exact": True}) == ("superseded", 2)
    assert fate(trace, 1, "members", {"member": "y"}) == ("live", None)
    # A union that adds nothing keeps the exact set.
    trace = run(replaced(1, members=frozenset({"x"})), merged(2, members=frozenset({"x"})))
    assert fate(trace, 0, "members", {"exact": True}) == ("live", None)
    assert fate(trace, 0, "members", {"member": "x"}) == ("coalesced", None)
    # A replacing write of another set supersedes the old members it drops.
    trace = run(replaced(1, members=frozenset({"x", "z"})), replaced(2, members=frozenset({"x"})))
    assert fate(trace, 0, "members", {"member": "z"}) == ("superseded", 2)
    assert fate(trace, 0, "members", {"member": "x"}) == ("coalesced", None)
    assert fate(trace, 0, "members", {"exact": True}) == ("superseded", 2)


def test_sequence_entries_keep_position_through_append_assign_and_removal():
    trace = run(merged(1, entries=("p", "q")), merged(2, entries=("r",)))
    assert fate(trace, 0, "entries", {"position": 1}) == ("live", None)
    assert fate(trace, 1, "entries", {"position": 0}) == ("live", None)
    trace = run(merged(1, entries=("p", "q")), replaced(2, entries=("p", "z")))
    assert fate(trace, 0, "entries", {"position": 0}) == ("coalesced", None)
    assert fate(trace, 0, "entries", {"position": 1}) == ("superseded", 2)
    trace = run(merged(1, entries=("p", "q")), (2, "deleted", {"entries": ("p",)}, "key", None))
    assert fate(trace, 0, "entries", {"position": 0}) == ("superseded", 2)
    assert fate(trace, 0, "entries", {"position": 1}) == ("live", None)
    assert not trace.problems


def test_reset_then_rewrite_never_revives_the_reset_value():
    trace = run(merged(1, mtu=1500), replaced(2, enabled=True), merged(3, mtu=1500))
    assert fate(trace, 0, "mtu") == ("reset", 2)
    assert fate(trace, 2, "mtu") == ("live", None)


def test_delete_then_recreate_starts_a_new_generation():
    trace = run(merged(1, present=True, mtu=1500), (2, "deleted", {"present": True}, "key", None),
                merged(3, present=True, mtu=1500))
    assert fate(trace, 0, "mtu") == ("retired", 2)
    assert fate(trace, 1, "present") == ("superseded", 3)
    assert fate(trace, 2, "mtu") == ("live", None)
    first = next(item for item in trace.contributions.values() if item["expression"].endswith(".0")
                 and item["attribute"] == "mtu")
    last = next(item for item in trace.contributions.values() if item["expression"].endswith(".2")
                and item["attribute"] == "mtu")
    assert last["generation"] > first["generation"]


def test_retire_then_recreate_with_the_same_value_keeps_the_old_origin_dead():
    # A replaced block rewrite of B retires A; a later task creates A again with the same mtu.
    trace = run(merged(1, key="A", mtu=1500), replaced(2, key="B", block=(), mtu=9000),
                merged(3, key="A", mtu=1500))
    assert fate(trace, 0, "mtu") == ("retired", 2)
    assert fate(trace, 2, "mtu") == ("live", None)
    old = next(item for item in trace.contributions.values() if item["expression"].endswith(".0")
               and item["attribute"] == "mtu")
    new = next(item for item in trace.contributions.values() if item["expression"].endswith(".2")
               and item["attribute"] == "mtu")
    assert new["generation"] == old["generation"] + 1


def test_platform_default_is_its_own_implicit_contribution():
    category = probe_category()
    binding = probe_binding_for(category)
    trace = proof.CompositionTrace()
    item = replace(engine.assert_named(category, binding, subject(), {"mtu": 1500}, "replaced"), sources=(1,))
    trace.expression(category, 0, sequence=1, action="probe", ordinal=0, entry="config[0]", item=item)
    composed, = engine.compose(category, [item], {binding.platform: binding}, trace=trace)
    filled = engine.fill_defaults(category, binding, composed, trace=trace)
    assert any(a.polarity is c.Polarity.DEFAULT for a in filled.assertions)
    default = next(item for item in trace.contributions.values() if item["polarity"] == "default")
    assert default["rule"] == "platform_default" and default["attribute"] == "enabled"
    assert trace.fates()[default["id"]]["outcome"] == "live"


def section_for(trace, leaf_attribute="mtu"):
    """A minimal proof section: one task, one leaf that demands one live contribution."""
    contribution = next(item for item in trace.contributions.values() if item["attribute"] == leaf_attribute)
    leaf = {"id": "1:config[0].mtu", "sequence": 1, "action": "probe", "device": "device",
            "path": "config[0].mtu", "entry": "config[0]", "label": {"disposition": "verified", "reason": None},
            "requirement": {"role": "value", "demands": [contribution["id"]]}}
    contributions = [{**item, "origins": [leaf["id"]] if item["id"] == contribution["id"] else [],
                      "rule": None if item["id"] == contribution["id"] else "vrf_definition_form"}
                     for item in trace.contributions.values()]
    fates = trace.fates()
    return {"version": proof.PROOF_VERSION, "recipes": {},
            "tasks": [{"sequence": 1, "action": "probe", "device": "device",
                       "label": {"disposition": "verified", "reason": None}, "checks_skipped": None}],
            "expressions": list(trace.expressions.values()), "contributions": contributions,
            "leaves": [leaf], "fates": [fates[cid] for cid in sorted(fates)], "gaps": [], "build_problems": []}


def test_declared_withholding_gives_its_reason_and_a_missing_recipe_is_an_integrity_failure(monkeypatch):
    monkeypatch.setattr(proof, "_feeds", lambda action: {"mtu": "mtu"})
    # The probe category is not registered, so the test names the kind of its mtu: a scalar.
    monkeypatch.setattr(proof, "_is_set", lambda category, attribute: False)
    # The probe action stands in for a migrated action here, so its adapter declares the
    # platform and the entry grammar a migrated adapter declares.
    monkeypatch.setattr(proof, "is_migrated", lambda action: action == "probe")
    declared = SimpleNamespace(platform=BINDING.platform, proof_entry_pattern=r"config\[(?:0|[1-9][0-9]*)\]")
    real = adapters.for_action
    monkeypatch.setattr(adapters, "for_action", lambda action: declared if action == "probe" else real(action))
    section = section_for(run(merged(1, mtu=1500)))
    resolutions, problems = proof.resolve(section, [])
    leaf = next(item for item in resolutions if item["path"] == "config[0].mtu")
    assert leaf["disposition"] == "integrity"
    assert "no declared recipe row proves" in leaf["detail"] and problems
    monkeypatch.setitem(proof.WITHHOLDING, "probe", (lambda record, expression: "remote_as_not_named",))
    resolutions, problems = proof.resolve(section, [])
    leaf = next(item for item in resolutions if item["path"] == "config[0].mtu")
    assert (leaf["disposition"], leaf["reason"]) == ("unclaimed", "remote_as_not_named") and not problems
    monkeypatch.setitem(proof.WITHHOLDING, "probe", (lambda record, expression: "made up",))
    resolutions, _problems = proof.resolve(section, [])
    assert next(item for item in resolutions if item["path"] == "config[0].mtu")["disposition"] == "integrity"


def test_unknown_version_and_a_contribution_with_two_fates_are_refused(monkeypatch):
    section = section_for(run(merged(1, mtu=1500)))
    with pytest.raises(proof.ProofError):
        proof.resolve({**section, "version": "converg.proof.v0"}, [])
    with pytest.raises(proof.ProofError):
        proof.resolve({**section, "fates": section["fates"] + section["fates"][:1]}, [])
    with pytest.raises(proof.ProofError):
        proof.resolve({**section, "fates": section["fates"][1:]}, [])


# Default tracing. The IOS probe binding gives `enabled` a platform default of true.
IOS_CATEGORY = probe_category()
IOS_BINDING = probe_binding_for(IOS_CATEGORY)


def filled(*expressions):
    """Compose then fill defaults with a fresh trace, as compilation does.

    Each expression is (sequence, state, values, key, block, resets). The traced and
    untraced results must be the same.
    """
    trace = proof.CompositionTrace()
    items = []
    for index, (sequence, state, values, key, block, resets) in enumerate(expressions):
        item = engine.assert_named(IOS_CATEGORY, IOS_BINDING, replace(subject(), key=key), values, state,
                                   block=block, resets=resets)
        item = replace(item, sources=(sequence,))
        trace.expression(IOS_CATEGORY, index, sequence=sequence, action="probe", ordinal=index,
                         entry=f"config[{index}]", item=item)
        items.append(item)
    bindings = {IOS_BINDING.platform: IOS_BINDING}

    def final(collector):
        composed = engine.compose(IOS_CATEGORY, items, bindings, trace=collector)
        return [engine.fill_defaults(IOS_CATEGORY, IOS_BINDING, item, trace=collector) for item in composed]

    result = final(trace)
    # The trace never changes the composed or filled result.
    assert result == final(None)
    return trace, result


def step(sequence, state, key="key", block=None, resets=None, **values):
    return (sequence, state, values, key, block, None if resets is None else frozenset(resets))


def defaults(trace, attribute="enabled"):
    """(expression, outcome, cause sequence, generation) of each default contribution, in order."""
    found = []
    fates = trace.fates()
    for cid, item in sorted(trace.contributions.items(), key=lambda pair: pair[1]["expression"]):
        if item["polarity"] == "default" and item["attribute"] == attribute:
            result = fates[cid]
            cause = trace.expressions[result["cause"]]["sequence"] if result["cause"] else None
            found.append((item["expression"], result["outcome"], cause, item["generation"]))
    return found


def filled_default(result):
    return [a.value for item in result for a in item.assertions
            if a.attribute == "enabled" and a.polarity is c.Polarity.DEFAULT]


def test_a_reset_default_superseded_by_a_later_explicit_value_is_recorded():
    trace, result = filled(step(1, "replaced", resets={"enabled"}, mtu=1500), step(2, "merged", enabled=False))
    # Final filling emits nothing, but task 1's admitted default effect was recorded.
    assert filled_default(result) == []
    assert defaults(trace) == [("e1.0", "superseded", 2, 0)]
    assert fate(trace, 1, "enabled") == ("live", None)
    assert not trace.problems


def test_a_surviving_default_belongs_to_the_writer_whose_reset_reached_it():
    trace, result = filled(step(1, "replaced", resets={"enabled"}, mtu=1500),
                           step(2, "replaced", resets={"mtu"}, mtu=1500))
    assert filled_default(result) == [True]
    # Task 2 replaced last, but its reset set does not reach enabled.
    assert defaults(trace) == [("e1.0", "live", None, 0)]
    assert not trace.problems


def test_reset_then_explicit_then_reset_again():
    trace, result = filled(step(1, "replaced", resets={"enabled"}, mtu=1500), step(2, "merged", enabled=False),
                           step(3, "replaced", resets={"enabled"}, mtu=1500))
    assert filled_default(result) == [True]
    assert defaults(trace) == [("e1.0", "superseded", 2, 0), ("e3.2", "live", None, 0)]
    assert fate(trace, 1, "enabled") == ("reset", 3)
    assert not trace.problems


def test_a_first_replaced_write_records_a_default_it_never_saw():
    # enabled never appeared in the composed values; the reset still reaches it.
    trace, result = filled(step(1, "replaced", mtu=1500))
    assert filled_default(result) == [True]
    assert defaults(trace) == [("e1.0", "live", None, 0)]
    assert not trace.problems


def test_a_later_reset_ends_the_earlier_default_owner():
    trace, result = filled(step(1, "replaced", resets={"enabled"}, mtu=1500),
                           step(2, "replaced", resets={"enabled"}, mtu=9000))
    assert filled_default(result) == [True]
    assert defaults(trace) == [("e1.0", "reset", 2, 0), ("e2.1", "live", None, 0)]


def test_a_retirement_between_resets_ends_the_default_owner():
    trace, _result = filled(step(1, "replaced", key="A", resets={"enabled"}, mtu=1500),
                           step(2, "replaced", key="B", block=(), mtu=9000),
                           step(3, "replaced", key="A", resets={"enabled"}, mtu=1500))
    owners = [item for item in defaults(trace) if item[0] in ("e1.0", "e3.2")]
    assert owners == [("e1.0", "retired", 2, 0), ("e3.2", "live", None, 1)]
    assert not trace.problems


def test_a_recreated_subject_never_revives_the_old_default_owner():
    trace, result = filled(step(1, "replaced", resets={"enabled"}, mtu=1500, present=True),
                           step(2, "deleted", present=True),
                           step(3, "replaced", resets={"enabled"}, mtu=1500, present=True))
    assert filled_default(result) == [True]
    assert defaults(trace) == [("e1.0", "retired", 2, 0), ("e3.2", "live", None, 2)]
    assert not trace.problems


def test_final_filling_adds_no_second_contribution_for_a_recorded_default():
    trace, result = filled(step(1, "replaced", mtu=1500))
    assert filled_default(result) == [True]
    assert len([item for item in trace.contributions.values() if item["polarity"] == "default"]) == 1
    # A default the trace never recorded at a reset is a problem, never a new contribution.
    trace.default("probe", replace(subject(), key="other"), "enabled", True)
    assert trace.problems == ["a default for probe has no replaced expression that reset it"]
    assert len([item for item in trace.contributions.values() if item["polarity"] == "default"]) == 1
