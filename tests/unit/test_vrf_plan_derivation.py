# SPDX-License-Identifier: GPL-3.0-or-later
"""Reading a plan derives the final intents and obligations of each traced category again.

The proof ledger holds the normalized expressions capture recorded. Composition, obligation
derivation and resolution are results, so the plan check recomputes them from the ledger and
refuses a stored result that differs. Each case edits one stored result, keeps the rest of
the plan consistent with it, refreshes the digest and expects a refusal.
"""
import json
from dataclasses import replace

import pytest
from ansible_collections.converg.verify.plugins.plugin_utils import bindings, planning, proof
from ansible_collections.converg.verify.plugins.plugin_utils import contract as c
from ansible_collections.converg.verify.plugins.plugin_utils import (
    obligations as obligations_module,
)
from ansible_collections.converg.verify.plugins.plugin_utils.records import Obligation, ReadInstance
from test_seal_logic import bgp_task
from test_vrf_leaf_rule import (
    GLOBAL,
    LEGACY,
    build,
    entry,
    labels,
    record,
    redigest,
    refused,
    sealed,
    vrfs,
)

INTENTS = "the stored intents differ from the replayed composition"


def vrf_intent(document, key):
    return next(item for item in document["intents"] if item["category"] == "vrf" and item["subject"]["key"] == key)


def assertion(intent, attribute):
    return next(item for item in intent["assertions"] if item["attribute"] == attribute)


@pytest.mark.parametrize("change", ["rd", "removed", "extra", "legacy_writer"])
def test_the_stored_intents_must_be_the_replayed_composition(change):
    if change == "legacy_writer":
        plan = build(vrfs(1, entry("BLUE", rd="1:1")), record(2, LEGACY, {"name": "BLUE", "rd": "2:2", "state": "present"}))
    else:
        plan = build(vrfs(1, entry("BLUE", rd="1:1")))
    assert not plan.problems
    document = sealed(plan)
    planning.verify_plan(document)
    blue = vrf_intent(document, "BLUE")
    if change == "rd":
        # The proof ledger and the obligation still prove 1:1; only the final intent changes.
        assertion(blue, "rd")["value"] = "9:9"
    elif change == "removed":
        document["intents"].remove(blue)
    elif change == "extra":
        document["intents"].append({**json.loads(json.dumps(blue)),
                                    "subject": {**blue["subject"], "key": "RED"}})
    else:
        # The legacy task wrote the final rd; it is part of the same category.
        assert assertion(blue, "rd")["value"] == "2:2"
        assertion(blue, "rd")["value"] = "3:3"
    refused(document, INTENTS)


OBLIGATIONS = "the stored obligations differ from the derivation of the replayed intents"
ANNOTATIONS = ("the order, the reads or a read device platform of a traced obligation differs "
               "from the planning rules")


def obligation(document, kind, key="BLUE"):
    return next(item for item in document["obligations"] if item["kind"] == kind and item["peer"] == key)


def refresh_hashes(document, obligation_id):
    """Recompute every stored support hash that names a row of this obligation."""
    stored = Obligation(**next(item for item in document["obligations"] if item["obligation_id"] == obligation_id))
    for resolution in document["proof"]["resolutions"]:
        for support in resolution["support"]:
            if support["obligation"] == obligation_id:
                row = next(row for row in stored.rows if row.field == support["field"])
                support["row"] = proof.row_hash(stored, row)


def no_state_plan():
    # No written state: the resolved mode is merged and the name is the only written leaf.
    plan = build(record(1, GLOBAL, {"config": {"vrfs": [entry("BLUE")]}}))
    assert not plan.problems
    assert labels(plan) == {(1, None): ("verified", None), (1, "config.vrfs[0].name"): ("verified", None)}
    document = sealed(plan)
    planning.verify_plan(document)
    return document


def test_an_obligation_that_drops_an_implied_effect_is_refused():
    document = no_state_plan()
    present = obligation(document, "vrf.present")
    # Capture still records the `vrf definition` form, and derivation puts it in the presence check.
    assert present["expected"] == {"present": True, "cli_format": "new"}
    assert sorted(row["field"] for row in present["rows"]) == ["cli_format", "present"]
    del present["expected"]["cli_format"]
    present["rows"] = [row for row in present["rows"] if row["field"] != "cli_format"]
    refresh_hashes(document, present["obligation_id"])
    refused(document, OBLIGATIONS)


def test_an_extra_obligation_is_refused():
    document = no_state_plan()
    extra = json.loads(json.dumps(obligation(document, "vrf.present")))
    extra["obligation_id"] = "f" * 16
    document["obligations"].append(extra)
    refused(document, OBLIGATIONS)


def test_a_changed_row_guard_is_refused():
    document = no_state_plan()
    present = obligation(document, "vrf.present")
    row = next(item for item in present["rows"] if item["field"] == "cli_format")
    # No leaf of this merged task names the CLI form, so no resolution reads this row.
    row["expected"] = row["expected"]["alternatives"][1][1]
    refresh_hashes(document, present["obligation_id"])
    refused(document, OBLIGATIONS)


@pytest.mark.parametrize("change", ["no_reads", "other_read", "samples", "read_command", "pack_platform"])
def test_planner_annotations_of_a_traced_obligation_follow_the_planning_rules(change):
    document = no_state_plan()
    present = obligation(document, "vrf.present")
    assert present["required_samples"] is None and present["reads"]
    if change == "no_reads":
        present["reads"] = []
    elif change == "other_read":
        present["reads"] = sorted({item["read"] for item in document["reads"]} - set(present["reads"]))[:1] or ["0" * 16]
    elif change == "samples":
        present["required_samples"] = 3
    elif change == "pack_platform":
        document["packs"]["ios-01"] = "arista.eos.eos"
    else:
        read = next(item for item in document["reads"] if item["read"] in present["reads"]
                    and item["read_id"] != "platform.identity")
        read["command"] = read["command"] + " | include BLUE"
    # The sample count is part of the sealed obligation, so the derivation check refuses it.
    refused(document, OBLIGATIONS if change == "samples" else ANNOTATIONS)



def test_traced_obligations_keep_the_order_the_planner_gives():
    # The derivation check matches obligations by identity, so only this check sees the order.
    plan = build(vrfs(1, entry("BLUE", rd="1:1"), entry("RED", rd="2:2")))
    assert not plan.problems
    document = sealed(plan)
    planning.verify_plan(document)
    assert [item["peer"] for item in document["obligations"]] == ["BLUE", "RED"]
    document["obligations"].reverse()
    refused(document, ANNOTATIONS)

def test_a_traced_obligation_without_its_reads_keeps_its_integrity_problem(monkeypatch):
    normal = no_state_plan()

    def unavailable(platform, read_id, cell):
        raise c.ReadUnavailableError(f"no read {read_id}")

    monkeypatch.setattr(bindings, "read_for", unavailable)
    plan = build(record(1, GLOBAL, {"config": {"vrfs": [entry("BLUE")]}}))
    assert [code for code, _detail in plan.problems] == ["INTEGRITY_FAILED"]
    assert all(item.reads == () for item in plan.obligations)
    document = sealed(plan)
    planning.verify_plan(document)
    # Drop the problem and publish the rows a plan with its reads would publish.
    document["problems"] = []
    document["coverage"] = normal["coverage"]
    refused(document, ANNOTATIONS)


def test_a_plan_held_in_memory_reads_the_same_as_its_stored_form():
    # A plan passed on without a JSON round trip keeps tuples; the digest reads them as lists.
    plan = build(vrfs(1, entry("BLUE", rd="1:1", route_target={"exports": ["65000:2", "65000:1"]})))
    plan.run_id = "run-1"
    planning.verify_plan({**plan.to_dict(), "digest": plan.digest()})


def contribution(section, attribute, component=None):
    return next(item for item in section["contributions"]
                if item["attribute"] == attribute and item["component"] == component)


def problems_after(plan, change):
    section = json.loads(json.dumps(plan.proof))
    change(section)
    _resolutions, problems = proof.resolve(section, plan.obligations)
    return problems


@pytest.mark.parametrize("change", ["rule_beside_origins", "repeated_origin", "unsorted_origins"])
def test_a_contribution_records_its_origins_in_canonical_form(change):
    plan = build(vrfs(1, entry("BLUE", rd="1:1", route_target={"exports": ["65000:1", "65000:1"]})))
    assert not plan.problems
    member = contribution(plan.proof, "configured_rt_export", {"member": "65000:1"})
    # Both written paths bind to the same canonical member, so it has two origins.
    assert member["origins"] == ["1:config.vrfs[0].route_target.exports[0]",
                                 "1:config.vrfs[0].route_target.exports[1]"]
    document = sealed(plan)
    planning.verify_plan(document)
    stored = contribution(document["proof"], "configured_rt_export", {"member": "65000:1"})
    rd = contribution(document["proof"], "rd")
    if change == "rule_beside_origins":
        # A written value cannot also advertise an implicit explanation.
        rd["rule"] = "vrf_definition_form"
        expected = f"contribution {rd['id']} has written origins and an implicit rule"
    elif change == "repeated_origin":
        rd["origins"] = rd["origins"] * 2
        expected = f"contribution {rd['id']} does not list its origins once each, in order"
    else:
        stored["origins"] = list(reversed(stored["origins"]))
        expected = f"contribution {stored['id']} does not list its origins once each, in order"
    _resolutions, problems = proof.resolve(document["proof"], plan.obligations)
    assert expected in problems
    refused(document, "a stored resolution differs")


def test_a_migrated_expression_follows_the_entry_grammar_and_platform_of_its_action():
    plan = build(vrfs(1, entry("BLUE", rd="1:1"), entry("RED", rd="2:2")))
    assert not plan.problems
    assert [(item["id"], item["entry"], item["platform"]) for item in plan.proof["expressions"]] == [
        ("e1.0", "config.vrfs[0]", "cisco.ios.ios"), ("e1.1", "config.vrfs[1]", "cisco.ios.ios")]

    def first(section):
        return section["expressions"][0]

    for entry_text in ("config.vrfs[00]", "config.vrfs[0].rd", "vrfs[0]", "config.vrfs[-1]", "anything"):
        problems = problems_after(plan, lambda section, text=entry_text: first(section).update(entry=text))
        assert "expression e1.0 of task 1 has an entry its action does not declare" in problems, entry_text
    problems = problems_after(plan, lambda section: first(section).update(platform="arista.eos.eos"))
    assert "expression e1.0 does not name the platform its action declares" in problems
    problems = problems_after(plan, lambda section: section["expressions"][1].update(entry="config.vrfs[0]"))
    assert "expression e1.1 of task 1 repeats the entry of another expression" in problems

    document = sealed(plan)
    planning.verify_plan(document)
    for change in ({"entry": "config.vrfs[00]"}, {"platform": "arista.eos.eos"}):
        edited = json.loads(json.dumps(document))
        edited["proof"]["expressions"][0].update(change)
        refused(edited)


# The proof evaluator and the digest tell true, 1 and 1.0 apart, so the plan check does too.


@pytest.mark.parametrize("hashes", ["kept", "refreshed"])
def test_a_row_guard_that_accepts_a_number_for_a_boolean_is_refused(hashes):
    document = no_state_plan()
    present = obligation(document, "vrf.present")
    row = next(item for item in present["rows"] if item["field"] == "present")
    guard = row["expected"]["alternatives"][0][0]
    assert guard == {"field": "being_deleted", "accepted": [True]}
    # The edited guard would no longer match a boolean being_deleted fact.
    guard["accepted"] = [1]
    if hashes == "refreshed":
        refresh_hashes(document, present["obligation_id"])
    refused(document, OBLIGATIONS)


@pytest.mark.parametrize("value", [1, 1.0])
def test_an_expected_value_of_another_json_type_is_refused(value):
    document = no_state_plan()
    present = obligation(document, "vrf.present")
    assert present["expected"]["present"] is True
    present["expected"]["present"] = value
    refused(document, OBLIGATIONS)


@pytest.mark.parametrize("change", ["present_number", "source_float"])
def test_a_stored_intent_of_another_json_type_is_refused(change):
    document = no_state_plan()
    blue = vrf_intent(document, "BLUE")
    if change == "present_number":
        # The source expression still asserts true.
        assert assertion(blue, "present")["value"] is True
        assertion(blue, "present")["value"] = 1
    else:
        assert blue["sources"] == [1]
        blue["sources"] = [1.0]
    refused(document, INTENTS)


@pytest.mark.parametrize("change", ["contribution_generation", "resolution_sequence", "gap_sequence"])
def test_a_stored_ledger_result_of_another_json_type_is_refused(change):
    plan = build(vrfs(1, entry("BLUE"), state="replaced"))
    assert not plan.problems
    document = sealed(plan)
    planning.verify_plan(document)
    section = document["proof"]
    if change == "contribution_generation":
        assert section["contributions"][0]["generation"] == 0
        section["contributions"][0]["generation"] = False
        because = "a stored contribution differs from the replayed composition"
    elif change == "resolution_sequence":
        assert section["resolutions"][0]["sequence"] == 1
        section["resolutions"][0]["sequence"] = True
        because = "a stored resolution differs from the recomputed one"
    else:
        assert section["gaps"][0]["sequence"] == 1
        section["gaps"][0]["sequence"] = True
        because = "the stored default gaps differ from the replayed composition"
    refused(document, because)


@pytest.mark.parametrize("field", ["read_parameter", "sample_count"])
def test_planner_annotations_are_compared_with_their_json_type(monkeypatch, field):
    document = no_state_plan()
    present = obligation(document, "vrf.present")
    sealing = planning._seal_reads

    def typed(plan, hosts):
        # VRF reads carry only text, so give the resealed records a typed value.
        reads, dependencies = sealing(plan, hosts)
        reads = {key: replace(item, parameters={"strict": True}) for key, item in reads.items()}
        return reads, dependencies

    def counted(intents, required_samples):
        # The sample count is set by the sealing rule, so give its obligations a count.
        return [replace(item, required_samples=1) for item in sealed_rule(intents, required_samples)]

    sealed_rule = obligations_module.sealed
    if field == "read_parameter":
        monkeypatch.setattr(planning, "_seal_reads", typed)
    else:
        monkeypatch.setattr(obligations_module, "sealed", counted)
    if field == "read_parameter":
        # A read parameter is text, so a stored read with a typed parameter is not a read
        # record at all: it is refused before any comparison, true and 1 alike. Each read
        # keeps the identity the text of its value gives, so only the type is wrong.
        for value in (True, 1):
            for read in document["reads"]:
                read["parameters"] = {"strict": value}
                read["read"] = ReadInstance.create(
                    read["device"], read["platform"], read["read_id"], c.Cell.from_dict(read["cell"]),
                    {"strict": str(value)}, read["command"]).read
            refused(document, READ_RECORD)
        return
    present["required_samples"] = 1
    planning.verify_plan(redigest(document))
    present["required_samples"] = True
    refused(document, OBLIGATIONS)


REPEATED_READ = "a stored read repeats the identity of another read"


def traced_read(document):
    present = obligation(document, "vrf.present")
    return next(item for item in document["reads"]
                if item["read"] in present["reads"] and item["read_id"] == "vrf.table")


@pytest.mark.parametrize("copy", ["changed_command", "identical"])
def test_a_stored_read_identity_occurs_once(copy):
    document = no_state_plan()
    original = traced_read(document)
    duplicate = json.loads(json.dumps(original))
    if copy == "changed_command":
        duplicate["command"] = duplicate["command"] + " | include BLUE"
    # The copy keeps the identity and goes before the correct record.
    document["reads"].insert(document["reads"].index(original), duplicate)
    refused(document, REPEATED_READ)


def mixed_plan(monkeypatch):
    from support.ledger import legacy_writer

    # The independent test writer keeps the legacy contract on eos-01.
    plan = build(vrfs(1, entry("BLUE", rd="1:1")), legacy_writer(
        monkeypatch, bgp_task(2, "eos-01", "10.100.0.1", "65001", "65002")))
    assert not plan.problems
    document = sealed(plan)
    planning.verify_plan(document)
    return document


def test_reads_of_untraced_categories_are_kept(monkeypatch):
    document = mixed_plan(monkeypatch)
    untraced = [item for item in document["reads"] if item["device"] == "eos-01"]
    assert untraced and not {item["read"] for item in untraced} & {
        read for item in document["obligations"] if item["category"] == "vrf" for read in item["reads"]}
    identities = [item["read"] for item in document["reads"]]
    assert len(identities) == len(set(identities))


DEVICE_LIST = "the stored device list is not a list of unique device names"
DEVICE_MISSING = "a device of a traced read is not in the stored device list"


@pytest.mark.parametrize("change", ["removed", "emptied", "duplicate", "blank_name", "number_name", "not_a_list"])
def test_every_device_of_a_traced_read_is_listed_once(change):
    document = no_state_plan()
    assert document["devices"] == ["ios-01"] and {item["device"] for item in document["reads"]} == {"ios-01"}
    because = DEVICE_LIST
    if change in ("removed", "emptied"):
        # The pack and the reads stay; only the device list loses the traced device.
        document["devices"].remove("ios-01")
        if change == "removed":
            document["devices"].append("eos-01")
        because = DEVICE_MISSING
    elif change == "duplicate":
        document["devices"].append("ios-01")
    elif change == "blank_name":
        document["devices"].append("")
    elif change == "number_name":
        document["devices"].append(1)
    else:
        document["devices"] = "ios-01"
    refused(document, because)


def test_devices_of_untraced_categories_are_kept(monkeypatch):
    document = mixed_plan(monkeypatch)
    assert document["devices"] == ["eos-01", "ios-01"]
    assert {item["device"] for item in document["reads"]
            if any(item["read"] in obligation["reads"] for obligation in document["obligations"]
                   if obligation["category"] == "vrf")} == {"ios-01"}


def test_the_final_obligation_of_a_legacy_writer_cannot_be_the_earlier_one():
    # The migrated task writes rd 1:1; the later legacy task writes 2:2, the final value.
    plan = build(vrfs(1, entry("BLUE", rd="1:1")), record(2, LEGACY, {"name": "BLUE", "rd": "2:2", "state": "present"}))
    assert not plan.problems
    document = sealed(plan)
    planning.verify_plan(document)
    earlier = sealed(build(vrfs(1, entry("BLUE", rd="1:1"))))
    final, first = obligation(document, "vrf.present"), obligation(earlier, "vrf.present")
    assert final["expected"]["rd"] == "2:2" and first["expected"]["rd"] == "1:1"
    # The final intent stays at 2:2; only the obligation goes back to the earlier 1:1 one.
    document["obligations"][document["obligations"].index(final)] = first
    refresh_hashes(document, first["obligation_id"])
    refused(document, OBLIGATIONS)


def test_the_obligation_of_a_legacy_vrf_beside_a_migrated_one_cannot_be_deleted():
    plan = build(vrfs(1, entry("BLUE", rd="1:1")), record(2, LEGACY, {"name": "RED", "rd": "2:2", "state": "present"}))
    assert not plan.problems
    assert labels(plan)[1, "config.vrfs[0].rd"] == ("verified", None)
    document = sealed(plan)
    planning.verify_plan(document)
    # No migrated leaf demands a RED row, but RED is part of the traced category.
    red = obligation(document, "vrf.present", "RED")
    document["obligations"].remove(red)
    refused(document, OBLIGATIONS)


# The plan check validates the stored policy before it seals the obligations again.
POLICY = "the stored sampling policy is not valid"


@pytest.mark.parametrize("change", ["order", "extra_pack", "missing_pack", "pack_platform", "samples", "timeout"])
def test_the_device_order_packs_and_policy_follow_the_planning_rules(change, monkeypatch):
    document = mixed_plan(monkeypatch)
    because = ""
    if change == "order":
        document["devices"].reverse()
        because = "the stored devices are not the dependency order of the sealed reads"
    elif change == "extra_pack":
        document["packs"]["ios-02"] = "cisco.ios.ios"
        because = "the stored packs are not the platforms of the sealed read devices"
    elif change == "missing_pack":
        del document["packs"]["eos-01"]
        because = "the stored packs are not the platforms of the sealed read devices"
    elif change == "pack_platform":
        # The untraced device's pack differs from its own sealed reads.
        document["packs"]["eos-01"] = "cisco.ios.ios"
        because = "the stored packs are not the platforms of the sealed read devices"
    elif change == "samples":
        document["sampling_policy"]["required_samples"] = 0
        because = POLICY
    else:
        # The sample count stays valid, so only the policy check sees the change.
        document["sampling_policy"]["read_timeout"] = 0
        because = POLICY
    refused(document, because)


READ_RECORD = "a stored read is not a read record"


@pytest.mark.parametrize("item", [None, 7, ["not", "a", "read"], "identity"])
def test_every_stored_read_is_a_read_record(item, monkeypatch):
    document = mixed_plan(monkeypatch)
    if item == "identity":
        # A well-formed read of the untraced device whose identity is not its request's.
        untraced = next(read for read in document["reads"] if read["device"] == "eos-01")
        untraced["read"] = "0" * 16
    else:
        document["reads"].append(item)
    refused(document, READ_RECORD)


@pytest.mark.parametrize("shape", ["mapping", "null"])
def test_the_stored_reads_are_a_list(shape, monkeypatch):
    document = mixed_plan(monkeypatch)
    document["reads"] = {read["read"]: read for read in document["reads"]} if shape == "mapping" else None
    refused(document, READ_RECORD)
