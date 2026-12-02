# SPDX-License-Identifier: GPL-3.0-or-later
"""The IOS L3 proof through the sealed source, the evidence file and the offline reader.

With the spool, every sealed writer of a traced category must be in the ledger, so a
dropped device, dropped L3 tasks or a dropped last migrated action are found from the
capture. Offline, a document without a proof section shows no verified row, and an edit
to a kept record or a resolution is refused.
"""
import json
from copy import deepcopy
from dataclasses import replace

import pytest
from ansible_collections.converg.verify.plugins.plugin_utils import (
    artifact,
    deciding,
    planning,
    proof,
)
from test_l3_leaf_rule import L3, interface, l3, member, v4
from test_vrf_categories import captures
from test_vrf_leaf_rule import GLOBAL, entry, redigest, vrfs
from test_vrf_source_anchor import SOURCE, omitted, on, plan_of, seal_of
from vrf_address_support import l3_task, run_addresses


def verified(rows):
    return [row for row in rows if row["disposition"] == "verified"]


def found(records, document, sequence):
    problems = planning.verify_source(document, seal_of(records), records)
    assert problems and all(item.startswith(SOURCE) for item in problems), problems
    assert any(f"task {sequence}" in item for item in problems), problems


def test_a_dropped_second_device_is_found_in_the_sealed_capture():
    first = l3(1, interface(ipv4=[v4("10.0.0.1/24")]))
    second = on("ios-02", l3(2, interface(ipv4=[v4("10.0.0.2/24")])))
    records = [first, second]
    assert planning.verify_source(plan_of(records), seal_of(records), records) == []
    document = omitted(records, [first])
    assert "ios-02" not in document["devices"] and "ios-02" not in document["packs"]
    found(records, document, 2)


def test_dropped_l3_tasks_beside_a_migrated_vrf_task_are_found_in_the_sealed_capture():
    blue = vrfs(1, entry("BLUE", rd="1:1"))
    records = [blue, l3(2, interface(ipv4=[v4("10.0.0.1/24")])), member(3), l3(4, interface("Loopback2"))]
    assert planning.verify_source(plan_of(records), seal_of(records), records) == []
    document = omitted(records, [blue])
    assert {task["action"] for task in document["proof"]["tasks"]} == {GLOBAL}
    found(records, document, 2)


@pytest.mark.parametrize("kept", ["nothing", "membership"])
def test_a_document_without_its_last_migrated_action_is_refused_with_the_capture(kept):
    address, membership = l3(1, interface(ipv4=[v4("10.0.0.1/24")])), member(2)
    records = [address, membership]
    document = plan_of([membership] if kept == "membership" else [])
    assert document.get("proof") is None
    problems = planning.verify_source(document, seal_of(records), records)
    assert any(item.startswith(SOURCE) and "no proof section" in item for item in problems), problems
    # Offline the edited document looks entirely legacy, so no row of it is shown as verified.
    reading = planning.read_plan(document)
    assert reading["contract"] == "legacy" and not verified(reading["coverage"])


def test_a_consistent_rewrite_of_a_kept_slot_is_found_only_with_the_capture():
    records = [l3(1, interface(ipv4=[v4("10.0.1.1/24", secondary=True), v4("10.0.2.1/24", secondary=True)]))]
    forged = json.loads(json.dumps(records[0]))
    for leaf in forged["fields"]["proof"]["leaves"]:
        # Swap which written item each member is attributed to, the whole item at once.
        if leaf["path"].startswith("config[0].ipv4["):
            other = "10.0.2.1/24" if leaf["component"] == {"member": "10.0.1.1/24"} else "10.0.1.1/24"
            leaf["component"] = {"member": other}
    document = plan_of([forged])
    document["proof"]["source"]["capture"] = plan_of(records)["proof"]["source"]["capture"]
    # Offline the rewrite is consistent with its own kept record: a known limit.
    planning.verify_plan(redigest(document))
    found(records, document, 1)


def test_the_mixed_vrf_and_l3_run_matches_its_sealed_capture():
    records = [vrfs(1, entry("BLUE", rd="1:1")), member(2), l3(3, interface(ipv4=[v4("10.0.0.1/24")]))]
    document = plan_of(records)
    planning.verify_plan(document)
    assert planning.verify_source(document, seal_of(records), records) == []
    reading = planning.read_plan(document)
    assert (reading["contract"], reading["anchored"]) == (proof.PROOF_VERSION, False)
    # The migrated rows keep their labels; the legacy membership row is not shown as verified.
    assert reading["coverage"] == [
        {**row, "disposition": "blocking"} if row["action"] not in (GLOBAL, L3) and row["disposition"] == "verified"
        else row for row in document["coverage"]]
    assert verified(reading["coverage"])


@pytest.fixture
def passing(monkeypatch, tmp_path):
    """A passing IOS L3 run through seal, observe, decide and enforce, and its evidence body."""
    outcome = run_addresses(monkeypatch, tmp_path, [l3_task("ios", ipv4=[{"address": "10.201.1.1/24"}])],
                            captures("ios"))
    assert outcome.result.status == "PASS", outcome.result.summary
    sealed = {**outcome.plan.to_dict(), "digest": outcome.plan.digest()}
    body, _counts = deciding.build_body_and_counts(sealed, [outcome.fragment])
    return sealed, outcome.result, body


def test_the_evidence_of_an_l3_run_carries_its_proof_and_reads_back_unanchored(passing):
    sealed, result, body = passing
    assert body["proof"] == sealed["proof"]
    assert {task["action"] for task in body["proof"]["tasks"]} == {L3}
    assert verified(result.coverage)
    public = artifact.recomputed_result(result, body)
    assert (public["reading"]["contract"], public["reading"]["anchored"]) == (proof.PROOF_VERSION, False)
    assert public["reading"]["coverage"] == result.coverage


def test_an_l3_artifact_without_its_proof_is_refused_and_a_relabeled_one_reads_as_legacy(passing):
    _sealed, result, body = passing
    stripped = {key: value for key, value in body.items() if key not in ("proof", "envelope")}
    with pytest.raises(artifact.ArtifactError, match="predates"):
        artifact.recomputed_result(result, stripped)
    relabeled = replace(result, coverage=[{**row, "action": "arista.eos.eos_l3_interfaces"} if row["action"] == L3
                                          else dict(row) for row in result.coverage])
    public = artifact.recomputed_result(relabeled, stripped)
    assert public["reading"]["contract"] == "legacy" and not verified(public["reading"]["coverage"])


@pytest.mark.parametrize("change", ["slot", "resolution"])
def test_an_edited_l3_proof_in_the_evidence_is_refused(passing, change):
    _sealed, result, body = passing
    body = deepcopy(body)
    section = body["proof"]
    if change == "slot":
        leaves = section["source"]["records"][0]["task"]["fields"]["proof"]["leaves"]
        leaf = next(item for item in leaves if item["path"] == "config[0].ipv4[0].address")
        leaf.update(attribute="ipv4_secondary", component={"member": "10.201.1.1/24"})
    else:
        name = next(item for item in section["resolutions"] if item["path"] == "config[0].name")
        name["support"] = []
    with pytest.raises(artifact.ArtifactError):
        artifact.recomputed_result(result, body)
