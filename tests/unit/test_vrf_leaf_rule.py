# SPDX-License-Identifier: GPL-3.0-or-later
"""IOS VRF global coverage: a verified leaf links to a live contribution and an actual row.

Every record here comes from the adapter's real `extract`, as the capture callback stores
it. Expected labels and rows are written out by hand; no case asks the resolver what the
answer should be.
"""
import json
from dataclasses import replace
from types import SimpleNamespace

import pytest
from ansible_collections.converg.verify.plugins.plugin_utils import (
    adapters,
    bindings,
    planning,
    proof,
)
from ansible_collections.converg.verify.plugins.plugin_utils import contract as c
from ansible_collections.converg.verify.plugins.plugin_utils import (
    obligations as obligations_module,
)
from ansible_collections.converg.verify.plugins.plugin_utils.categories import vrf
from ansible_collections.converg.verify.plugins.plugin_utils.records import Obligation
from test_capture_arguments import callback, make_result, records, spool_text, vault  # noqa: F401
from test_seal_logic import HOSTVARS, bgp_task

GLOBAL = "cisco.ios.ios_vrf_global"
LEGACY = "cisco.ios.ios_vrf"
GUARD = (c.FieldIn("being_deleted", frozenset({True})), c.OneOf(frozenset()))


def test_the_adapter_declares_which_actions_use_the_rule():
    # The registry is collected from the adapters, so core code names no action.
    assert bindings.PROOF_ACTIONS == frozenset({"arista.eos.eos_bgp_address_family", "arista.eos.eos_bgp_global",
                                                "cisco.ios.ios_bgp_global", GLOBAL, LEGACY, "arista.eos.eos_vrf", "arista.eos.eos_vrf_global",
                                                "cisco.ios.ios_vrf_address_family", "cisco.ios.ios_vrf_interfaces",
                                                "arista.eos.eos_l3_interfaces", "cisco.ios.ios_l3_interfaces",
                                                "community.okd.k8s", "redhat.openshift.k8s", "kubernetes.core.k8s",
                                                "kubernetes.core.k8s_json_patch", "cisco.ios.ios_acls", "arista.eos.eos_acls",
                                                "cisco.ios.ios_lacp", "arista.eos.eos_lacp",
                                                "arista.eos.eos_lacp_interfaces", "cisco.ios.ios_lacp_interfaces",
                                                "arista.eos.eos_lag_interfaces", "cisco.ios.ios_lag_interfaces",
                                                "arista.eos.eos_acl_interfaces", "cisco.ios.ios_acl_interfaces",
                                                "cisco.ios.ios_ospfv2", "arista.eos.eos_ospfv2",
                                                "cisco.ios.ios_ospfv3", "arista.eos.eos_ospfv3",
                                                "cisco.ios.ios_ospf_interfaces", "arista.eos.eos_ospf_interfaces"})
    assert proof.is_migrated(GLOBAL)
    for action in ("example.collection.unadmitted", None):
        assert not proof.is_migrated(action)


def record(sequence, action, args):
    adapter = adapters.for_action(action)
    return {"sequence": sequence, "action": action, "host": "ios-01", "args_available": True,
            "arg_keys": sorted(args), "fields": adapter.extract(args),
            "start_status": "paired", "started_monotonic": 0, "ended_monotonic": 1,
            "started_at": "2026-10-11T00:00:00Z", "ended_at": "2026-10-11T00:00:01Z"}


def vrfs(sequence, *entries, state="merged"):
    return record(sequence, GLOBAL, {"config": {"vrfs": list(entries)}, "state": state})


def entry(name="CV_A", **values):
    return {"name": name, **values}


def build(*records, **kwargs):
    return planning.build_plan(list(records), HOSTVARS, **kwargs)


def labels(plan, sequence=None):
    return {(item["sequence"], item["path"]): (item["disposition"], item["reason"])
            for item in plan.coverage if sequence is None or item["sequence"] == sequence}


def resolution(plan, sequence, path):
    return next(item for item in plan.proof["resolutions"]
                if item["sequence"] == sequence and item["path"] == path)


def inner(row):
    """The comparison inside the being_deleted guard, or None when the guard is not there."""
    expected = row.expected
    if (isinstance(expected, c.Conditional) and len(expected.alternatives) == 2
            and tuple(expected.alternatives[0]) == GUARD and expected.alternatives[1][0] is None):
        return expected.alternatives[1][1]
    return None


def supporting_rows(plan, sequence, path):
    """The actual rows a resolution names, found by obligation and field."""
    found = []
    for support in resolution(plan, sequence, path)["support"]:
        obligation = next(item for item in plan.obligations if item.obligation_id == support["obligation"])
        found.append((obligation, next(row for row in obligation.rows if row.field == support["field"])))
    return found


def no_verified(plan):
    return [item for item in plan.coverage if item["disposition"] == "verified"]


def test_capture_metadata_accounts_for_every_written_leaf_without_raw_values():
    args = {"config": {"vrfs": [entry(rd="1.10:100", description="Secret text 9", vpn={"id": "1:1"},
                                      vnet={"tag": 7},
                                      route_target={"exports": ["65000:2", "65000:1", "65000:2"],
                                                    "imports": ["65000:9"]})]},
            "state": "merged"}
    fields = adapters.for_action(GLOBAL).extract(args)
    metadata = fields["proof"]
    assert metadata["version"] == proof.CAPTURE_PROOF_VERSION
    assert metadata["entries"][0]["entry"] == "config.vrfs[0]"
    leaves = {leaf["path"]: leaf for leaf in metadata["leaves"]}
    assert set(leaves) == set(fields["leaf_paths"])
    assert len(leaves) == len(metadata["leaves"])
    assert leaves["state"] == {"path": "state", "role": "state"}
    assert leaves["config.vrfs[0].name"]["attribute"] == "present"
    assert leaves["config.vrfs[0].rd"]["attribute"] == "rd"
    assert leaves["config.vrfs[0].description"]["attribute"] == "description_digest"
    assert leaves["config.vrfs[0].vpn.id"]["attribute"] == "vpn_id"
    # Each route target path binds to its own written value, in written order.
    assert [leaves[f"config.vrfs[0].route_target.exports[{index}]"]["component"] for index in range(3)] == [
        {"member": "65000:2"}, {"member": "65000:1"}, {"member": "65000:2"}]
    assert leaves["config.vrfs[0].vnet.tag"] == {
        "path": "config.vrfs[0].vnet.tag", "no_claim": "uncertified_read", "rule": "uncertified_form"}
    assert leaves["config.vrfs[0].route_target.imports[0]"]["rule"] == "uncertified_form"
    assert "Secret text 9" not in json.dumps(fields)


def test_an_overwritten_rd_is_superseded_and_the_later_rd_is_verified():
    plan = build(vrfs(1, entry(rd="1:1")), vrfs(2, entry(rd="2:2")))
    assert not plan.problems
    assert labels(plan) == {
        (1, None): ("verified", None), (1, "config.vrfs[0].name"): ("verified", None),
        (1, "config.vrfs[0].rd"): ("unclaimed", "superseded_by_later_task"),
        (1, "state"): ("unclaimed", "superseded_by_later_task"),
        (2, None): ("verified", None), (2, "config.vrfs[0].name"): ("verified", None),
        (2, "config.vrfs[0].rd"): ("verified", None), (2, "state"): ("verified", None)}
    cause = resolution(plan, 1, "config.vrfs[0].rd")["cause"]
    assert (cause["sequence"], cause["entry"], cause["action"], cause["outcome"]) == (
        2, "config.vrfs[0]", GLOBAL, "superseded")
    (obligation, row), = supporting_rows(plan, 2, "config.vrfs[0].rd")
    assert obligation.kind == "vrf.present" and obligation.device == "ios-01" and obligation.peer == "CV_A"
    assert inner(row) == c.Equals("2:2")
    for sequence in (1, 2):
        (obligation, row), = supporting_rows(plan, sequence, "config.vrfs[0].name")
        assert row.field == "present" and inner(row) == c.Equals(True)
    # Obligations are those of the final intent: one vrf.present with rd 2:2.
    assert [(item.kind, dict(item.expected)) for item in plan.obligations] == [
        ("vrf.present", {"present": True, "cli_format": "new", "rd": "2:2"})]


def test_an_equal_rd_in_two_tasks_coalesces_and_both_stay_verified():
    plan = build(vrfs(1, entry(rd="1:1")), vrfs(2, entry(rd="1:1")))
    assert not plan.problems
    assert all(disposition == "verified" for disposition, _reason in labels(plan).values())
    for sequence in (1, 2):
        (_obligation, row), = supporting_rows(plan, sequence, "config.vrfs[0].rd")
        assert inner(row) == c.Equals("1:1")


def test_same_task_duplicate_entries_never_name_a_later_task():
    plan = build(vrfs(1, entry(rd="1:1"), entry(rd="2:2")))
    assert not plan.problems
    assert labels(plan)[1, "config.vrfs[0].rd"] == ("unclaimed", "superseded_in_same_task")
    assert labels(plan)[1, "config.vrfs[1].rd"] == ("verified", None)
    assert labels(plan)[1, "state"] == ("unclaimed", "superseded_in_same_task")
    cause = resolution(plan, 1, "config.vrfs[0].rd")["cause"]
    assert (cause["sequence"], cause["entry"]) == (1, "config.vrfs[1]")
    assert not any(reason == "superseded_by_later_task" for _disposition, reason in labels(plan).values())


def test_a_replaced_task_naming_another_vrf_does_not_retire_the_first():
    plan = build(vrfs(1, entry(rd="1:1")), vrfs(2, entry("CV_B", rd="3:3"), state="replaced"),
                 vrfs(3, entry(rd="1:1")))
    assert not plan.problems
    assert labels(plan)[1, "config.vrfs[0].rd"] == ("verified", None)
    assert labels(plan)[3, "config.vrfs[0].rd"] == ("verified", None)
    assert {item.peer for item in plan.obligations} == {"CV_A", "CV_B"}


@pytest.mark.parametrize("order", ["global_first", "legacy_first"])
def test_a_legacy_task_that_writes_the_same_rd_is_a_recorded_cause(order):
    legacy_args = {"name": "CV_A", "rd": "2:2" if order == "global_first" else "1:1", "state": "present"}
    if order == "global_first":
        plan = build(vrfs(1, entry(rd="1:1")), record(2, LEGACY, legacy_args))
        assert labels(plan)[1, "config.vrfs[0].rd"] == ("unclaimed", "superseded_by_later_task")
        cause = resolution(plan, 1, "config.vrfs[0].rd")["cause"]
        assert (cause["sequence"], cause["action"], cause["entry"], cause["key"]) == (2, LEGACY, "task", "CV_A")
        assert labels(plan)[1, "config.vrfs[0].name"] == ("verified", None)
    else:
        plan = build(record(1, LEGACY, legacy_args), vrfs(2, entry(rd="2:2")))
        assert labels(plan)[2, "config.vrfs[0].rd"] == ("verified", None)
        (_obligation, row), = supporting_rows(plan, 2, "config.vrfs[0].rd")
        assert inner(row) == c.Equals("2:2")
    assert not plan.problems


def test_a_later_merge_that_adds_a_target_ends_the_replaced_exact_set():
    plan = build(vrfs(1, entry(route_target={"exports": ["65000:1"]}), state="replaced"),
                 vrfs(2, entry(route_target={"exports": ["65000:2"]})))
    assert not plan.problems
    assert labels(plan)[1, "state"] == ("unclaimed", "superseded_by_later_task")
    assert labels(plan)[1, "config.vrfs[0].route_target.exports[0]"] == ("verified", None)
    assert labels(plan)[2, "config.vrfs[0].route_target.exports[0]"] == ("verified", None)
    for sequence in (1, 2):
        (obligation, row), = supporting_rows(plan, sequence, "config.vrfs[0].route_target.exports[0]")
        assert obligation.kind == "vrf.configured" and obligation.expected["comparison"] == "exact"
        assert inner(row) == c.OrderedEquals(("65000:1", "65000:2"))
    cause = resolution(plan, 1, "state")["cause"]
    assert cause["sequence"] == 2


def test_each_route_target_path_keeps_its_own_value_through_a_later_replace():
    written = vrfs(1, entry(route_target={"exports": ["65000:2", "65000:1", "65000:2"]}))
    plan = build(written)
    assert not plan.problems
    assert all(labels(plan)[1, f"config.vrfs[0].route_target.exports[{index}]"] == ("verified", None)
               for index in range(3))
    plan = build(written, vrfs(2, entry(route_target={"exports": ["65000:1"]}), state="replaced"))
    assert not plan.problems
    assert labels(plan)[1, "config.vrfs[0].route_target.exports[0]"] == ("unclaimed", "superseded_by_later_task")
    assert labels(plan)[1, "config.vrfs[0].route_target.exports[1]"] == ("verified", None)
    assert labels(plan)[1, "config.vrfs[0].route_target.exports[2]"] == ("unclaimed", "superseded_by_later_task")
    (_obligation, row), = supporting_rows(plan, 1, "config.vrfs[0].route_target.exports[1]")
    assert inner(row) == c.OrderedEquals(("65000:1",))


def edited_rows(monkeypatch, change):
    """Derive the real obligations, then change the vrf.present rd row as `change` says."""
    product = obligations_module.derive

    def derive(intents):
        result = []
        for item in product(intents):
            if item.kind == "vrf.present":
                rows = tuple(change(row) if row.field == "rd" else row for row in item.rows)
                item = replace(item, rows=rows)
            result.append(item)
        return result

    monkeypatch.setattr(obligations_module, "derive", derive)


@pytest.mark.parametrize("change", [
    pytest.param(lambda row: replace(row, expected=c.Conditional((GUARD, (None, c.Equals("9:9"))))), id="value"),
    pytest.param(lambda row: replace(row, subject=replace(row.subject, device="ios-02")), id="device"),
    pytest.param(lambda row: replace(row, subject=replace(row.subject, cell=vrf.AF_CELLS[0])), id="cell"),
    pytest.param(lambda row: replace(row, expected=c.Equals("2:2")), id="guard"),
])
def test_a_row_that_does_not_prove_the_contribution_is_an_integrity_failure(monkeypatch, change):
    edited_rows(monkeypatch, change)
    plan = build(vrfs(1, entry(rd="2:2")))
    assert "INTEGRITY_FAILED" in {code for code, _detail in plan.problems}
    assert any("config.vrfs[0].rd" in detail and "no declared recipe row proves" in detail
               for _code, detail in plan.problems)
    assert no_verified(plan) == []


def test_a_plan_voided_by_an_intent_conflict_publishes_no_verified_row():
    plan = build(vrfs(1, entry(rd="1:1")), bgp_task(2, "ios-01", "10.100.0.2", "65002", "65001"),
                 bgp_task(3, "ios-01", "10.100.0.2", "65003", "65001"))
    assert [code for code, _detail in plan.problems] == ["INTENT_CONFLICT"]
    assert no_verified(plan) == []
    assert labels(plan)[1, "config.vrfs[0].rd"] == ("blocking", None)
    assert labels(plan)[2, None] == ("blocking", None)


def test_a_plan_voided_by_an_integrity_failure_publishes_no_verified_row():
    conflict = bgp_task(2, "ios-01", "10.100.0.2", "65002", "65001")
    conflict["action"] = "arista.eos.eos_bgp_global"
    plan = build(vrfs(1, entry(rd="1:1")), conflict, bgp_task(3, "ios-01", "10.100.0.3", "65002", "65001"))
    assert "INTEGRITY_FAILED" in {code for code, _detail in plan.problems}
    assert plan.obligations
    assert no_verified(plan) == []


@pytest.mark.parametrize("shape", ["mixed", "legacy_only"])
def test_a_sealed_voided_plan_publishes_no_verified_row_of_any_action(shape):
    if shape == "mixed":
        conflict = bgp_task(2, "ios-01", "10.100.0.2", "65002", "65001")
        conflict["action"] = "arista.eos.eos_bgp_global"
        plan = build(vrfs(1, entry(rd="1:1")), conflict, bgp_task(3, "ios-01", "10.100.0.3", "65002", "65001"))
        assert "INTEGRITY_FAILED" in {code for code, _detail in plan.problems} and plan.proof is not None
    else:
        plan = build(bgp_task(2, "ios-01", "10.100.0.2", "65002", "65001"),
                     bgp_task(3, "ios-01", "10.100.0.2", "65003", "65001"))
        assert [code for code, _detail in plan.problems] == ["INTENT_CONFLICT"] and plan.proof is None
    assert no_verified(plan) == []
    document = sealed(plan)
    planning.verify_plan(document)
    # Only the valid BGP task's blocking rows go back to verified; the problem stays.
    restored = [item for item in document["coverage"] if item["sequence"] == 3 and item["disposition"] == "blocking"]
    assert restored
    for item in restored:
        item.update(disposition="verified", reason=None)
    with pytest.raises(planning.PlanIntegrityError) as error:
        planning.verify_plan(redigest(document))
    assert str(error.value) == "sealed plan integrity failed: a voided plan publishes a verified row"


@pytest.mark.parametrize("metadata", [None, "converg.proof.v0"])
def test_a_record_without_current_proof_metadata_asks_for_recapture(metadata):
    stored = vrfs(1, entry(rd="1:1"))
    if metadata is None:
        del stored["fields"]["proof"]
    else:
        stored["fields"]["proof"]["version"] = metadata
    plan = build(stored)
    problems = [detail for code, detail in plan.problems if code == "INTEGRITY_FAILED"]
    assert len(problems) == 1 and "Recapture the run" in problems[0]
    assert "converg.proof.v1" in problems[0]
    assert no_verified(plan) == []


def sealed(plan):
    plan.run_id = "run-1"
    document = json.loads(json.dumps(plan.to_dict()))
    return {**document, "digest": planning.Plan.digest(SimpleNamespace(to_dict=lambda: document))}


def redigest(document):
    body = {key: value for key, value in document.items() if key != "digest"}
    return {**body, "digest": planning.Plan.digest(SimpleNamespace(to_dict=lambda: body))}


def refused(document, because=""):
    with pytest.raises(planning.PlanIntegrityError) as error:
        planning.verify_plan(redigest(document))
    assert because in str(error.value.__cause__)


def test_a_sealed_proof_section_verifies_and_enters_the_digest():
    plan = build(vrfs(1, entry(rd="1:1")), vrfs(2, entry(rd="2:2")))
    document = sealed(plan)
    planning.verify_plan(document)
    assert document["proof"]["version"] == proof.PROOF_VERSION
    changed = json.loads(json.dumps(document))
    changed["proof"]["gaps"] = [{"sequence": 1, "attribute": "description"}]
    with pytest.raises(planning.PlanIntegrityError):
        planning.verify_plan(changed)


def test_a_forged_coalesced_fate_is_refused_by_replay():
    plan = build(vrfs(1, entry(rd="1:1")), vrfs(2, entry(rd="2:2")), vrfs(3, entry(rd="1:1")))
    assert labels(plan)[1, "config.vrfs[0].rd"] == ("unclaimed", "superseded_by_later_task")
    document = sealed(plan)
    planning.verify_plan(document)
    section = document["proof"]
    leaves = {leaf["id"]: leaf for leaf in section["leaves"]}
    first = leaves["1:config.vrfs[0].rd"]["requirement"]["demands"][0]
    third = leaves["3:config.vrfs[0].rd"]["requirement"]["demands"][0]
    fates = {fate["contribution"]: fate for fate in section["fates"]}
    key = fates[third]["key"]
    fates[first].update(outcome="coalesced", cause=None, key=key)
    fates[third].update(outcome="coalesced")
    copied = next(item for item in section["resolutions"] if item["sequence"] == 3
                  and item["path"] == "config.vrfs[0].rd")
    target = next(item for item in section["resolutions"] if item["sequence"] == 1
                  and item["path"] == "config.vrfs[0].rd")
    target.update(disposition="verified", reason=None, cause=None,
                  support=[{**copied["support"][0], "contribution": first}])
    for item in document["coverage"]:
        if item["sequence"] == 1 and item["path"] == "config.vrfs[0].rd":
            item.update(disposition="verified", reason=None)
    # The structure alone is consistent now; only replaying composition finds the forgery.
    resolutions, problems = proof.resolve(section, plan.obligations)
    assert next(item for item in resolutions if item["sequence"] == 1
                and item["path"] == "config.vrfs[0].rd")["disposition"] == "verified"
    assert not problems
    refused(document, "a stored fate differs from the replayed composition")


def test_hand_edited_plans_are_refused():
    plan = build(vrfs(1, entry(rd="1:1")), vrfs(2, entry(rd="2:2")))
    base = sealed(plan)

    def edit(change, because=""):
        document = json.loads(json.dumps(base))
        change(document)
        refused(document, because)

    edit(lambda document: document.pop("proof"), "has no proof section")
    edit(lambda document: document["proof"].update(version="converg.proof.v1"), "unknown proof contract version")

    def dangling(document):
        leaf = next(item for item in document["proof"]["leaves"] if item["path"] == "config.vrfs[0].rd")
        leaf["requirement"]["demands"] = ["0" * 16]
    edit(dangling)

    def foreign(document):
        # Task 1's rd claims task 2's contribution and resolution.
        leaves = {item["id"]: item for item in document["proof"]["leaves"]}
        leaves["1:config.vrfs[0].rd"]["requirement"] = leaves["2:config.vrfs[0].rd"]["requirement"]
        source = next(item for item in document["proof"]["resolutions"]
                      if item["sequence"] == 2 and item["path"] == "config.vrfs[0].rd")
        target = next(item for item in document["proof"]["resolutions"]
                      if item["sequence"] == 1 and item["path"] == "config.vrfs[0].rd")
        target.update({key: value for key, value in source.items() if key != "sequence"})
        for item in document["coverage"]:
            if item["sequence"] == 1 and item["path"] == "config.vrfs[0].rd":
                item.update(disposition="verified", reason=None)
    edit(foreign)

    def stored_row(document):
        # Only the actual row changes; the obligation's kind and expected stay intact.
        obligation = next(item for item in document["obligations"] if item["kind"] == "vrf.present")
        row = next(item for item in obligation["rows"] if item["field"] == "rd")
        row["expected"]["alternatives"][1][1]["value"] = "9:9"
    edit(stored_row)

    def guard(document):
        obligation = next(item for item in document["obligations"] if item["kind"] == "vrf.present")
        row = next(item for item in obligation["rows"] if item["field"] == "rd")
        row["expected"] = row["expected"]["alternatives"][1][1]
    edit(guard)

    def coverage_only(document):
        for item in document["coverage"]:
            if item["sequence"] == 1 and item["path"] == "config.vrfs[0].rd":
                item.update(disposition="verified", reason=None)
    edit(coverage_only)

    def no_claim(document):
        # A declared no-claim on a leaf its rule does not cover, made consistent by hand.
        leaf = next(item for item in document["proof"]["leaves"] if item["id"] == "2:config.vrfs[0].rd")
        del leaf["requirement"]
        leaf["no_claim"] = {"reason": "no_admission_for_leaf", "rule": "unadmitted_leaf", "vaulted": False}
        leaf["label"] = {"disposition": "unclaimed", "reason": "no_admission_for_leaf"}
        for item in document["proof"]["contributions"]:
            item["origins"] = [origin for origin in item["origins"] if origin != leaf["id"]]
            if not item["origins"] and item["rule"] is None and item["attribute"] == "rd":
                item["rule"] = "replaced_resets_unnamed"
        target = next(item for item in document["proof"]["resolutions"]
                      if item["sequence"] == 2 and item["path"] == "config.vrfs[0].rd")
        target.update(disposition="unclaimed", reason="no_admission_for_leaf", support=[])
        for item in document["coverage"]:
            if item["sequence"] == 2 and item["path"] == "config.vrfs[0].rd":
                item.update(disposition="unclaimed", reason="no_admission_for_leaf")
    edit(no_claim, "a stored resolution differs")

    def forge_verified(document, sequence, path, demands, support_from):
        leaf = next(item for item in document["proof"]["leaves"]
                    if item["sequence"] == sequence and item["path"] == path)
        leaf["requirement"]["demands"] = demands
        source = next(item for item in document["proof"]["resolutions"]
                      if item["sequence"] == sequence and item["path"] == support_from)
        target = next(item for item in document["proof"]["resolutions"]
                      if item["sequence"] == sequence and item["path"] == path)
        target.update(disposition="verified", reason=None, cause=None, support=source["support"])
        for item in document["coverage"]:
            if item["sequence"] == sequence and item["path"] == path:
                item.update(disposition="verified", reason=None)

    def present_of_task_1(document):
        name = next(item for item in document["proof"]["leaves"] if item["id"] == "1:config.vrfs[0].name")
        return name["requirement"]["demands"]

    def wrong_feed(document):
        # Task 2's rd also claims its entry's present value, proved by the present row.
        leaves = {item["id"]: item for item in document["proof"]["leaves"]}
        rd, name = leaves["2:config.vrfs[0].rd"], leaves["2:config.vrfs[0].name"]
        present = name["requirement"]["demands"]
        rd["requirement"]["demands"] = sorted(present + rd["requirement"]["demands"])
        for item in document["proof"]["contributions"]:
            if item["id"] in present:
                item["origins"] = sorted({*item["origins"], rd["id"]})
        resolutions = {(item["sequence"], item["path"]): item for item in document["proof"]["resolutions"]}
        resolutions[2, "config.vrfs[0].rd"]["support"] = (
            resolutions[2, "config.vrfs[0].name"]["support"] + resolutions[2, "config.vrfs[0].rd"]["support"])
    edit(wrong_feed, "a stored resolution differs")

    def state_subset(document):
        # Task 1's state claims only the surviving present value, not its whole set of effects.
        forge_verified(document, 1, "state", present_of_task_1(document), "config.vrfs[0].name")
    edit(state_subset, "a stored resolution differs")

    def swapped_index(document):
        expressions = document["proof"]["expressions"]
        expressions[0]["index"], expressions[1]["index"] = expressions[1]["index"], expressions[0]["index"]
    edit(swapped_index, "not in run order")


def refresh_support(document, obligation_id, field):
    """Recompute the stored support hash of every resolution that names this row."""
    stored = next(item for item in document["obligations"] if item["obligation_id"] == obligation_id)
    obligation = Obligation(**stored)
    row = next(row for row in obligation.rows if row.field == field)
    for resolution in document["proof"]["resolutions"]:
        for support in resolution["support"]:
            if support["obligation"] == obligation_id and support["field"] == field:
                support["row"] = proof.row_hash(obligation, row)


def test_a_row_that_reads_another_vrf_never_proves_a_contribution():
    plan = build(vrfs(1, entry("BLUE", rd="1:1"), entry("RED", rd="1:1")))
    assert not plan.problems
    # A normal build never reads a VRF field from another record.
    assert all(row.evidence is None for item in plan.obligations for row in item.rows)
    assert labels(plan)[1, "config.vrfs[0].rd"] == ("verified", None)
    document = sealed(plan)
    planning.verify_plan(document)
    blue = next(item for item in document["obligations"] if item["kind"] == "vrf.present" and item["peer"] == "BLUE")
    row = next(item for item in blue["rows"] if item["field"] == "rd")
    # Subject, field, expectation, polarity, temporal mode and ceiling stay as they are.
    row["evidence"] = {"device": "ios-01", "category": "vrf", "cell": {}, "key": "RED", "field": "rd"}
    refresh_support(document, blue["obligation_id"], "rd")
    # Derivation of the replayed intents gives no such row, so reading the plan refuses it.
    refused(document, "the stored obligations differ from the derivation of the replayed intents")
    # The recipe refuses the row by itself too, given the edited obligations.
    resolutions, _problems = proof.resolve(document["proof"], [Obligation(**item) for item in document["obligations"]])
    rd = next(item for item in resolutions if item["sequence"] == 1 and item["path"] == "config.vrfs[0].rd")
    assert (rd["disposition"], rd["detail"]) == ("integrity", "no declared recipe row proves its rd contribution")


def rows_of(document, sequence, path):
    return [item for item in document["coverage"] if item["sequence"] == sequence and item["path"] == path]


def change_identity(document, change):
    proof_section = document["proof"]
    if change == "coverage_device":
        rows_of(document, 1, "config.vrfs[0].rd")[0]["device"] = "ios-02"
    elif change == "coverage_action":
        rows_of(document, 1, "config.vrfs[0].rd")[0]["action"] = LEGACY
    elif change == "leaf_device":
        next(item for item in proof_section["leaves"] if item["path"] == "config.vrfs[0].rd")["device"] = "ios-02"
    elif change == "expression_action":
        proof_section["expressions"][0]["action"] = LEGACY
    elif change == "expression_entry":
        proof_section["expressions"][0]["entry"] = None
    elif change == "task_twice":
        # The task, its resolution and its row all appear twice, so they still agree.
        proof_section["tasks"].append(dict(proof_section["tasks"][0]))
        task_row = next(item for item in proof_section["resolutions"] if item["path"] is None)
        proof_section["resolutions"].insert(0, dict(task_row))
        document["coverage"].append(dict(rows_of(document, 1, None)[0]))
    elif change == "row_twice":
        document["coverage"].append(dict(rows_of(document, 1, "config.vrfs[0].rd")[0]))


@pytest.mark.parametrize("change", ["coverage_device", "coverage_action", "leaf_device", "expression_action",
                                    "expression_entry", "task_twice", "row_twice"])
def test_task_leaf_expression_and_coverage_must_name_the_same_task(change):
    plan = build(vrfs(1, entry(rd="1:1")))
    assert labels(plan)[1, "config.vrfs[0].rd"] == ("verified", None)
    document = sealed(plan)
    planning.verify_plan(document)
    change_identity(document, change)
    # A repeated task is refused as a repeated identity, not by a later check.
    refused(document, "proof section repeats an identity" if change == "task_twice" else "")


def test_resolve_names_each_broken_identity():
    plan = build(vrfs(1, entry(rd="1:1")))
    base = json.loads(json.dumps(plan.proof))

    def problems_after(change):
        section = json.loads(json.dumps(base))
        change(section)
        resolutions, problems = proof.resolve(section, plan.obligations)
        details = {item["path"]: item["detail"] for item in resolutions}
        return problems, details

    def renamed(section):
        section["expressions"][0]["id"] = "e9.9"
        for item in section["contributions"]:
            item["expression"] = "e9.9"
    problems, _details = problems_after(renamed)
    assert any("expression e9.9 does not carry its canonical identity" in item for item in problems)

    def other_action(section):
        section["expressions"][0]["action"] = "example.collection.legacy"
    problems, details = problems_after(other_action)
    assert any("expression e1.0 of another action claims a migrated task or an entry" in item for item in problems)
    assert details["config.vrfs[0].rd"] == "the requirement names a contribution of another action or device"

    def other_device(section):
        section["tasks"][0]["device"] = "ios-02"
    problems, details = problems_after(other_device)
    assert any("expression e1.0 does not belong to its task's action and device" in item for item in problems)
    assert details["config.vrfs[0].rd"] == "the leaf does not name its task's identity, action and device"

    def no_entry(section):
        section["expressions"][0]["entry"] = None
        # A migrated expression keeps the origin rule even without an entry.
        rd = next(item for item in section["contributions"] if item["attribute"] == "rd")
        rd.update(origins=[], rule=None)
        section["leaves"] = [leaf for leaf in section["leaves"] if leaf["path"] != "config.vrfs[0].rd"]
    problems, _details = problems_after(no_entry)
    assert any("expression e1.0 of task 1 has no valid entry" in item for item in problems)
    assert any("of task 1 has no origin" in item for item in problems)

    def unknown_skip(section):
        section["tasks"][0]["checks_skipped"] = "made_up"
    problems, _details = problems_after(unknown_skip)
    assert any("task 1 does not name a migrated action and its device" in item for item in problems)

    section = json.loads(json.dumps(base))
    section["tasks"].append(dict(section["tasks"][0]))
    with pytest.raises(proof.ProofError, match="repeats an identity"):
        proof.resolve(section, plan.obligations)


def test_a_task_whose_written_leaf_checks_were_skipped_keeps_that_row():
    stored = vrfs(1, entry(rd="1:1"))
    stored["fields"].update(checks_skip_reason="template", written_check="skipped", alias_check="skipped")
    plan = build(stored)
    assert not plan.problems
    assert [(item["path"], item["disposition"], item["reason"]) for item in plan.coverage if item["path"] is None] == [
        (None, "verified", None), (None, "unclaimed", "written_leaf_and_alias_checks_skipped_template")]
    document = sealed(plan)
    planning.verify_plan(document)
    document["coverage"] = [item for item in document["coverage"]
                            if item["reason"] != "written_leaf_and_alias_checks_skipped_template"]
    refused(document, "does not publish its resolutions")


def test_only_the_state_leaf_takes_the_state_rule():
    plan = build(vrfs(1, entry("BLUE", rd="1:1", vnet={"tag": 7})))
    assert labels(plan)[1, "config.vrfs[0].vnet.tag"] == ("unclaimed", "uncertified_read")
    assert labels(plan)[1, "state"] == ("verified", None)
    document = sealed(plan)
    planning.verify_plan(document)
    section = document["proof"]
    leaves = {leaf["path"]: leaf for leaf in section["leaves"]}
    vnet, state = leaves["config.vrfs[0].vnet.tag"], leaves["state"]
    # 1. The vnet leaf takes a copy of the real state requirement, with role state.
    del vnet["no_claim"]
    vnet["requirement"] = json.loads(json.dumps(state["requirement"]))
    # 2. Its candidate label becomes verified.
    vnet["label"] = {"disposition": "verified", "reason": None}
    # 3. The state resolution is copied to the vnet path, and its coverage says verified.
    resolutions = {(item["sequence"], item["path"]): item for item in section["resolutions"]}
    resolutions[1, "config.vrfs[0].vnet.tag"].update(
        {key: value for key, value in resolutions[1, "state"].items() if key != "path"})
    rows_of(document, 1, "config.vrfs[0].vnet.tag")[0].update(disposition="verified", reason=None)
    # 4. The digest is fresh (refused() refreshes it).
    refused(document, "a stored resolution differs")


@pytest.mark.parametrize("path", ["config.vrfs[0].vnet.tag", "config.vrfs[0].rd"], ids=["declared_feed", "no_feed"])
def test_a_leaf_takes_its_role_only_from_the_adapter(path):
    # The vnet leaf has a declared value feed. The rd leaf, with no entry, has no declared
    # feed, so no role at all. Neither may carry a copy of the state requirement.
    plan = build(vrfs(1, entry("BLUE", rd="1:1", vnet={"tag": 7})))
    section = json.loads(json.dumps(plan.proof))
    leaves = {leaf["path"]: leaf for leaf in section["leaves"]}
    leaf = leaves[path]
    leaf.pop("no_claim", None)
    leaf["requirement"] = json.loads(json.dumps(leaves["state"]["requirement"]))
    leaf["label"] = {"disposition": "verified", "reason": None}
    if path == "config.vrfs[0].rd":
        leaf["entry"] = None
    resolutions, _problems = proof.resolve(section, plan.obligations)
    resolved = next(item for item in resolutions if item["sequence"] == 1 and item["path"] == path)
    assert resolved["detail"] == "the adapter does not declare this role for the leaf's path"


@pytest.mark.parametrize("path", ["config.vrfs[0].rd", None])
def test_an_unclaimed_label_on_an_admitted_leaf_is_refused(path):
    plan = build(vrfs(1, entry("BLUE", rd="1:1")))
    assert labels(plan)[1, path] == ("verified", None)
    document = sealed(plan)
    planning.verify_plan(document)
    section = document["proof"]
    # The requirement and the contribution's origins stay intact; only the label changes.
    excuse = {"disposition": "unclaimed", "reason": "no_admission_for_leaf"}
    if path is None:
        section["tasks"][0]["label"] = dict(excuse)
    else:
        next(item for item in section["leaves"] if item["path"] == path)["label"] = dict(excuse)
    resolution = next(item for item in section["resolutions"] if item["path"] == path)
    resolution.update(**excuse, support=[])
    rows_of(document, 1, path)[0].update(**excuse)
    refused(document, "a stored resolution differs")


def test_resolve_checks_each_leaf_declaration(monkeypatch):
    plan = build(vrfs(1, entry("BLUE", rd="1:1", vnet={"tag": 7})))
    base = json.loads(json.dumps(plan.proof))

    def details(change):
        section = json.loads(json.dumps(base))
        change(section)
        resolutions, _problems = proof.resolve(section, plan.obligations)
        return {item["path"]: item["detail"] for item in resolutions}

    def no_claim(section):
        return next(item for item in section["leaves"] if item["path"] == "config.vrfs[0].vnet.tag")["no_claim"]

    assert details(lambda section: no_claim(section).update(vaulted="yes"))[
        "config.vrfs[0].vnet.tag"] == "the declared no-claim is malformed"
    # The vault reason needs the vault fact, and the fact needs the vault reason.
    assert details(lambda section: no_claim(section).update(vaulted=True))[
        "config.vrfs[0].vnet.tag"] == "the candidate label is not the one the leaf's declaration gives"
    # A later admission table that no longer admits rd turns its stored requirement into a failure.
    adapter = adapters.for_action(GLOBAL)
    monkeypatch.setattr(adapter, "proof_no_claim_holds",
                        lambda rule, path, context=None: rule == "unadmitted_leaf" and path == "config.vrfs[0].rd")
    assert details(lambda section: None)["config.vrfs[0].rd"] == (
        "a declared no-claim rule covers this leaf, so it cannot carry a requirement")


def test_a_vaulted_unclaimed_leaf_keeps_its_vault_reason(callback):  # noqa: F811
    raw = {"config": {"vrfs": [{"name": "CV_A", "rd": "1:1", "route_target": {"export": vault("65000:7")}}]},
           "state": "merged"}
    callback.v2_runner_on_ok(make_result(GLOBAL, raw))
    stored = records()[-1]
    plan = planning.build_plan([stored], {"device-01": {"ansible_network_os": "cisco.ios.ios"}})
    assert not plan.problems
    sequence = stored["sequence"]
    assert labels(plan)[sequence, "config.vrfs[0].route_target.export"] == ("unclaimed", "vaulted_value")
    assert labels(plan)[sequence, "config.vrfs[0].rd"] == ("verified", None)
    planning.verify_plan(sealed(plan))
    assert "65000:7" not in json.dumps(plan.to_dict())


@pytest.mark.parametrize("hide", ["rows", "rows_and_gaps"])
def test_a_replaced_task_cannot_hide_its_default_gaps(hide):
    plan = build(vrfs(1, entry("BLUE"), state="replaced"))
    assert not plan.problems
    assert labels(plan) == {
        (1, None): ("verified", None), (1, "config.vrfs[0].name"): ("verified", None), (1, "state"): ("verified", None),
        (1, "description"): ("unclaimed", "no_platform_default"), (1, "vpn_id"): ("unclaimed", "no_platform_default")}
    state = resolution(plan, 1, "state")
    assert state["gaps"] == ["description", "vpn_id"]
    assert sorted(support["field"] for support in state["support"]) == [
        "cli_format", "configured_rt_export", "description_digest", "present", "rd"]
    document = sealed(plan)
    planning.verify_plan(document)
    document["coverage"] = [item for item in document["coverage"] if item["reason"] != "no_platform_default"]
    if hide == "rows_and_gaps":
        document["proof"]["gaps"] = []
        next(item for item in document["proof"]["resolutions"] if item["path"] == "state")["gaps"] = []
    refused(document)


def test_an_expression_names_only_its_own_task_as_its_source():
    plan = build(vrfs(1, entry("BLUE"), state="replaced"), vrfs(2, entry("BLUE"), state="replaced"))
    assert not plan.problems
    assert labels(plan, 2)[2, "description"] == ("unclaimed", "no_platform_default")
    assert resolution(plan, 2, "state")["gaps"] == ["description", "vpn_id"]
    document = sealed(plan)
    planning.verify_plan(document)
    # Move the gaps to task 1 by naming it as the source of task 2's expression.
    section = document["proof"]
    next(item for item in section["expressions"] if item["id"] == "e2.0")["sources"] = [1]
    for gap in section["gaps"]:
        gap["sequence"] = 1
    section["gaps"].sort(key=lambda item: (item["sequence"], item["attribute"]))
    states = {item["sequence"]: item for item in section["resolutions"] if item["path"] == "state"}
    states[1]["gaps"], states[2]["gaps"] = states[2]["gaps"], []
    for item in document["coverage"]:
        if item["reason"] == "no_platform_default":
            item["sequence"] = 1
    refused(document)
    # The replayed intents differ too, so resolution must name the expression itself.
    _resolutions, problems = proof.resolve(section, plan.obligations)
    assert "expression e2.0 does not name its own task as its source" in problems


def test_a_no_claim_rule_is_checked_by_its_predicate():
    plan = build(vrfs(1, entry(rd="1:1", vnet={"tag": 7})))
    assert labels(plan)[1, "config.vrfs[0].vnet.tag"] == ("unclaimed", "uncertified_read")
    document = sealed(plan)
    planning.verify_plan(document)
    # Relabel the uncertified leaf as unadmitted, everywhere at once. The leaf is admitted.
    leaf = next(item for item in document["proof"]["leaves"] if item["path"] == "config.vrfs[0].vnet.tag")
    leaf["no_claim"] = {**leaf["no_claim"], "reason": "no_admission_for_leaf", "rule": "unadmitted_leaf"}
    leaf["label"] = {"disposition": "unclaimed", "reason": "no_admission_for_leaf"}
    for item in [*document["proof"]["resolutions"], *document["coverage"]]:
        if item["sequence"] == 1 and item["path"] == "config.vrfs[0].vnet.tag":
            item["reason"] = "no_admission_for_leaf"
    refused(document, "a stored resolution differs")


def test_a_contains_row_proves_a_member_and_never_an_exact_set():
    plan = build(vrfs(1, entry(route_target={"exports": ["65000:1"]})))
    obligation = next(item for item in plan.obligations if item.kind == "vrf.configured")
    row = next(row for row in obligation.rows if row.field == "configured_rt_export")
    assert obligation.expected["comparison"] == "contains"
    assert isinstance(inner(row), c.OrderedSubsequence)
    subject = c.SubjectKey("ios-01", c.Cell(), "CV_A")
    member = {"id": "m", "attribute": "configured_rt_export", "component": {"member": "65000:1"},
              "value": "65000:1", "polarity": "asserted"}
    exact = {**member, "id": "x", "component": {"exact": True}, "value": ["65000:1"]}
    assert proof.find_support(member, subject, "vrf", plan.obligations)["field"] == "configured_rt_export"
    assert proof.find_support(exact, subject, "vrf", plan.obligations) is None


@pytest.mark.parametrize("damage", ["leaf", "unclaimed_leaf", "implicit"])
def test_incomplete_capture_metadata_is_an_integrity_failure(damage):
    stored = vrfs(1, entry(rd="1:1", vnet={"tag": 7}))
    metadata = stored["fields"]["proof"]
    if damage in ("leaf", "unclaimed_leaf"):
        # A leaf classification already labels unclaimed must still be accounted for.
        path = "config.vrfs[0].rd" if damage == "leaf" else "config.vrfs[0].vnet.tag"
        metadata["leaves"] = [leaf for leaf in metadata["leaves"] if leaf["path"] != path]
        expected = f"leaf {path} of task 1 has no declared origin"
    else:
        metadata["entries"][0]["implicit"] = []
        expected = "of task 1 has no origin"
    plan = build(stored)
    assert any(code == "INTEGRITY_FAILED" and expected in detail for code, detail in plan.problems)
    assert no_verified(plan) == []


def test_an_old_plan_with_migrated_coverage_and_no_proof_section_is_refused():
    plan = build(vrfs(1, entry(rd="1:1")))
    document = sealed(plan)
    document.pop("proof")
    with pytest.raises(planning.PlanIntegrityError) as error:
        planning.verify_plan(redigest(document))
    assert str(error.value) == (
        "sealed plan integrity failed: the plan predates the converg.proof.v2 proof contract; "
        "capture the run again with this converg version")


def test_the_capture_callback_binds_proof_to_written_leaves_and_the_effective_device(callback):  # noqa: F811
    raw = {"config": {"vrfs": [{"name": "CV_A", "rd": "65123:4567"}]}}
    result = make_result(GLOBAL, raw)
    result.task.delegate_to = "ios-02"
    callback.v2_runner_on_ok(result)
    stored = records()[-1]
    assert stored["host"] == "ios-02" and stored["fields"]["state"] == "merged"
    # The resolved arguments hold the default state; the playbook did not write it.
    assert "state" not in stored["fields"]["leaf_paths"]
    assert [leaf["path"] for leaf in stored["fields"]["proof"]["leaves"]] == [
        "config.vrfs[0].name", "config.vrfs[0].rd"]
    hostvars = {"ios-02": {"ansible_network_os": "cisco.ios.ios"},
                "device-01": {"ansible_network_os": "cisco.ios.ios"}}
    plan = planning.build_plan([stored], hostvars)
    assert not plan.problems
    assert {leaf["device"] for leaf in plan.proof["leaves"]} == {"ios-02"}
    assert labels(plan)[stored["sequence"], "config.vrfs[0].rd"] == ("verified", None)
    (obligation, row), = supporting_rows(plan, stored["sequence"], "config.vrfs[0].rd")
    assert obligation.device == "ios-02" and inner(row) == c.Equals("65123:4567")


def test_a_vaulted_rd_is_not_claimed_and_never_stored(callback):  # noqa: F811
    raw = {"config": {"vrfs": [{"name": "CV_A", "rd": vault("65123:4567")}]}, "state": "merged"}
    callback.v2_runner_on_ok(make_result(GLOBAL, raw))
    stored = records()[-1]
    assert "65123:4567" not in spool_text()
    plan = planning.build_plan([stored], {"device-01": {"ansible_network_os": "cisco.ios.ios"}})
    assert labels(plan)[stored["sequence"], None] == ("unclaimed", "vaulted_value")
    assert no_verified(plan) == []
    assert "65123:4567" not in json.dumps(plan.to_dict())



def test_uncertified_rule_never_covers_a_table_leaf():
    adapter = adapters.for_action(GLOBAL)
    holds = adapter.proof_no_claim_holds
    # rd, vpn.id and name are admitted through the table read, not the certified-form gate.
    for path in ("config.vrfs[0].rd", "config.vrfs[0].vpn.id", "config.vrfs[0].name"):
        assert not holds("uncertified_form", path)
        assert not holds("unadmitted_leaf", path)
    assert holds("uncertified_form", "config.vrfs[0].vnet.tag")
    assert holds("uncertified_form", "config.vrfs[0].route_target.imports[0]")
    assert not holds("uncertified_form", "config.vrfs[0].route_target.exports[0]")
    assert not holds("uncertified_form", "config.vrfs[0].description")
    assert holds("unadmitted_leaf", "config.vrfs[0].route_target.exports")
    assert not holds("made_up_rule", "config.vrfs[0].vnet.tag")


def test_an_implicit_origin_is_checked_by_its_rule():
    plan = build(vrfs(1, entry(rd="1:1")))
    section = json.loads(json.dumps(plan.proof))
    rd = next(item for item in section["contributions"] if item["attribute"] == "rd")
    # A merged rd with a value is written, never implied by replaced.
    rd.update(origins=[], rule="replaced_resets_unnamed")
    section["leaves"] = [leaf for leaf in section["leaves"] if leaf["path"] != "config.vrfs[0].rd"]
    _resolutions, problems = proof.resolve(section, plan.obligations)
    assert any(f"contribution {rd['id']} of task 1 has no origin" in problem for problem in problems)
    cli = next(item for item in section["contributions"] if item["attribute"] == "cli_format")
    assert cli["rule"] == "vrf_definition_form" and not cli["origins"]
