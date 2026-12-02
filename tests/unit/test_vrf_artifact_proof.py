# SPDX-License-Identifier: GPL-3.0-or-later
"""The evidence file carries the proof section, and reading it back derives like the plan check.

Each run goes through the real seal, observe, decide and enforce actions. The edits then
change one part of the evidence body and expect the artifact check to refuse it.
"""
import json
from copy import deepcopy
from dataclasses import replace
from pathlib import Path

import pytest
from ansible_collections.converg.verify.plugins.plugin_utils import (
    artifact,
    deciding,
    planning,
    proof,
)
from ansible_collections.converg.verify.plugins.plugin_utils import contract as c
from ansible_collections.converg.verify.plugins.plugin_utils.records import ReadInstance
from derived_gate import install, run_flow
from test_derived_reads import UP
from test_vrf_categories import captures, clean_spool, global_args, run_actions, task  # noqa: F401


@pytest.fixture
def passing(monkeypatch, tmp_path):
    """A passing IOS VRF global run: its sealed plan, decision, evidence body and written file."""
    plan, fragment, result, published = run_actions(
        monkeypatch, tmp_path, task("ios", "vrf_global", global_args("ios", rd="65001:101")), captures("ios"))
    assert result.status == "PASS", result.summary
    sealed = {**plan.to_dict(), "digest": plan.digest()}
    body, _counts = deciding.build_body_and_counts(sealed, [fragment])
    return sealed, result, body, published


def test_the_evidence_body_carries_the_proof_and_the_planned_envelope(passing):
    sealed, result, body, published = passing
    assert body["proof"] == sealed["proof"]
    assert body["envelope"] == {name: sealed[name] for name in
                                ("coverage", "problems", "devices", "packs", "sampling_policy", "reads")}
    # The written evidence file holds both, and reading it back accepts them.
    written = json.loads(Path(published["converg_evidence_path"]).read_text())
    assert written["proof"] == sealed["proof"] and written["envelope"] == body["envelope"]
    artifact.recomputed_result(result, body)


def test_a_plan_that_fails_its_own_check_gives_no_proof_part(passing):
    sealed, _result, _body, _published = passing
    tampered = deepcopy(sealed)
    tampered["proof"]["gaps"] = [{"sequence": 1, "attribute": "description"}]
    body, _counts = deciding.build_body_and_counts(tampered, [])
    assert "proof" not in body and "envelope" not in body


def refused(result, body, because=""):
    with pytest.raises(artifact.ArtifactError) as error:
        artifact.recomputed_result(result, body)
    assert because in str(error.value)
    return str(error.value)


@pytest.mark.parametrize("change", ["extra_field", "fate_key", "no_envelope", "source_record_field", "problem_text"])
def test_the_proof_part_has_a_strict_shape(passing, change):
    _sealed, result, body, _published = passing
    body = deepcopy(body)
    section = body["proof"]
    if change == "extra_field":
        section["contributions"][0]["note"] = "x"
    elif change == "fate_key":
        live = next(item for item in section["fates"] if item["key"] is not None)
        live["key"] = live["key"] + " "
    elif change == "no_envelope":
        del body["envelope"]
    elif change == "source_record_field":
        section["source"]["records"][0]["task"]["raw"] = {}
    else:
        section["problems"].append("line\nbreak")
    # The shape is the first layer of the body check, before any meaning is derived.
    with pytest.raises(artifact.ArtifactError, match="body.proof|body.envelope"):
        artifact._validate_body(body)
    refused(result, body)


CHECK = "sealed plan integrity failed"


@pytest.mark.parametrize("change", ["intent", "fate", "coverage", "devices", "device_order", "packs", "policy",
                                    "source"])
def test_reading_the_evidence_back_derives_like_the_plan_check(passing, change):
    _sealed, result, body, _published = passing
    body = deepcopy(body)
    section, envelope = body["proof"], body["envelope"]
    because = CHECK
    if change == "intent":
        rd = next(item for item in body["intent"][0]["assertions"] if item["attribute"] == "rd")
        rd["value"] = "65001:999"
    elif change == "fate":
        section["fates"][0]["outcome"] = "superseded"
    elif change == "coverage":
        row = next(item for item in envelope["coverage"] if item["path"] == "config.vrfs[0].rd")
        row.update(disposition="unclaimed", reason="no_admission_for_leaf")
    elif change == "devices":
        envelope["devices"] = []
    elif change == "device_order":
        envelope["devices"] = ["ios-01", "ios-01"]
    elif change == "packs":
        envelope["packs"] = {**envelope["packs"], "eos-01": "arista.eos.eos"}
    elif change == "policy":
        envelope["sampling_policy"]["required_samples"] = 0
    else:
        section["source"]["records"][0]["task"]["fields"]["state"] = "replaced"
    refused(result, body, because)


def test_the_decision_must_publish_the_planned_coverage(passing):
    _sealed, result, body, _published = passing
    # Coverage that says less than the plan: the state row is gone from the envelope only.
    edited = deepcopy(body)
    edited["envelope"]["coverage"] = [item for item in edited["envelope"]["coverage"] if item["path"] != "state"]
    refused(result, edited)
    # The decision drops a verified row that the planned envelope still publishes.
    fewer = replace(result, coverage=[item for item in result.coverage if item["path"] != "state"])
    refused(fewer, body, "a passing decision does not publish the planned coverage")


def test_writing_evidence_runs_the_same_check(passing, tmp_path):
    _sealed, result, body, _published = passing
    edited = deepcopy(body)
    edited["proof"]["fates"][0]["outcome"] = "superseded"
    with pytest.raises(artifact.ArtifactError, match=CHECK):
        artifact.write(tmp_path / "evidence", "run-2", result, edited, runtime={})
    assert not (tmp_path / "evidence" / "converg-run-2.json").exists()


PREDATES = ("artifact integrity failed: the evidence predates the converg.proof.v2 proof contract; "
            "capture the run again with this converg version")


def test_evidence_without_a_proof_part_is_refused_for_a_migrated_verified_row(passing):
    _sealed, result, body, _published = passing
    stripped = {key: value for key, value in body.items() if key not in ("proof", "envelope")}
    assert refused(result, stripped) == PREDATES
    # An envelope never stands without its proof section.
    refused(result, {**stripped, "envelope": body["envelope"]})


def test_evidence_of_a_legacy_run_needs_no_proof_part(monkeypatch, tmp_path):
    plan, fragment, result, _published = run_actions(
        monkeypatch, tmp_path, task("eos", "vrf_global", global_args("eos")), captures("eos"))
    assert result.status == "PASS" and plan.proof is None
    body, _counts = deciding.build_body_and_counts({**plan.to_dict(), "digest": plan.digest()}, [fragment])
    assert "proof" not in body
    # Accepted, but read offline it shows no verified row (test_offline_reading.py).
    reading = artifact.recomputed_result(result, body)["reading"]
    assert reading["contract"] == "legacy" and not any(row["disposition"] == "verified" for row in reading["coverage"])


@pytest.mark.parametrize("change", ["appended_ordinary", "repeated_planned"])
def test_a_plan_without_templates_has_no_concrete_reads(passing, change):
    sealed, result, body, _published = passing
    body = deepcopy(body)
    planned = body["envelope"]["reads"][0]
    if change == "repeated_planned":
        body["reads"].append(dict(planned))
    else:
        # A well-formed read of another device that no template derives.
        other = ReadInstance.create("ios-02", planned["platform"], planned["read_id"], c.Cell.from_dict(planned["cell"]),
                                    planned["parameters"], planned["command"])
        body["reads"].append(other.to_dict())
    refused(result, body)
    # The suffix check alone refuses it: without a template there is no concrete read.
    with pytest.raises(artifact.ArtifactError, match="repeat a read identity|concrete derived reads differ"):
        artifact.validate_concrete_reads(sealed, body["reads"], body["observations"])


@pytest.fixture
def derived(monkeypatch, tmp_path):
    """A real two-device run whose dependent device reads through a derived template."""
    install(monkeypatch)
    flow = run_flow(monkeypatch, tmp_path, UP)
    assert flow.result.status == "PASS"
    body, _counts = deciding.build_body_and_counts(flow.sealed, flow.fragments)
    return flow.sealed, body


def test_a_real_derived_suffix_is_accepted(derived):
    sealed, body = derived
    assert len(body["reads"]) > len(sealed["reads"])
    artifact.validate_concrete_reads(sealed, body["reads"], body["observations"])


@pytest.mark.parametrize("change", ["appended_ordinary", "repeated_planned", "parameter", "template", "dropped"])
def test_a_concrete_read_must_be_derived_from_the_planned_templates(derived, change):
    sealed, body = derived
    reads = deepcopy(body["reads"])
    planned = len(sealed["reads"])
    if change == "appended_ordinary":
        ordinary = next(item for item in sealed["reads"] if "derivation" not in item)
        moved = ReadInstance.create("other-device", ordinary["platform"], ordinary["read_id"],
                                    c.Cell.from_dict(ordinary["cell"]), ordinary["parameters"], ordinary["command"])
        reads.append(moved.to_dict())
    elif change == "repeated_planned":
        reads.append(dict(sealed["reads"][0]))
    elif change == "parameter":
        item = reads[planned]
        reads[planned] = ReadInstance.create(item["device"], item["platform"], item["read_id"],
                                             c.Cell.from_dict(item["cell"]), {"peer": "z"}, "show synthetic peer z",
                                             templates=tuple(item["templates"])).to_dict()
    elif change == "template":
        item = reads[planned]
        reads[planned] = ReadInstance.create(item["device"], item["platform"], item["read_id"],
                                             c.Cell.from_dict(item["cell"]), item["parameters"], item["command"],
                                             templates=()).to_dict()
    else:
        reads.pop()
    with pytest.raises(artifact.ArtifactError):
        artifact.validate_concrete_reads(sealed, reads, body["observations"])
    # The plan check itself is unchanged by any of these.
    assert proof.same(sealed["reads"], body["reads"][:planned]) and planning.verify_plan(sealed) is None


def test_a_repeated_read_identity_is_refused_before_any_lookup(derived):
    sealed, body = derived
    # The same planned read twice, in the plan and in the evidence, so the prefix still matches.
    plan = {**sealed, "reads": [sealed["reads"][0], *sealed["reads"]]}
    reads = [body["reads"][0], *body["reads"]]
    with pytest.raises(artifact.ArtifactError, match="repeat a read identity"):
        artifact.validate_concrete_reads(plan, reads, body["observations"])
