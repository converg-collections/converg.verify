# SPDX-License-Identifier: GPL-3.0-or-later
"""A plan or evidence file read without its sealed capture cannot show where it came from.

Offline, the action names in a document cannot be trusted, so a document without a proof
section shows no verified row, and says why. A document with a proof section is checked
in full first; its labels are shown as not anchored to the sealed capture. Decide and
enforce read with the sealed capture and keep every label as it is. The stored bytes are
never changed: the reading is the reader's own assessment.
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
    spool,
)
from derived_gate import install, probe_task, run_flow
from test_derived_reads import UP
from test_seal_logic import bgp_task
from test_vrf_artifact_proof import passing  # noqa: F401
from test_vrf_categories import clean_spool  # noqa: F401
from test_vrf_leaf_rule import GLOBAL, entry, redigest, vrfs
from test_vrf_source_anchor import on, plan_of, sealed_run


def verified(rows):
    return [row for row in rows if row["disposition"] == "verified"]


def legacy_view(rows):
    return [{**row, "disposition": "blocking", "reason": None} if row["disposition"] == "verified" else dict(row)
            for row in rows]


def test_a_relabeled_artifact_read_offline_shows_no_verified_row(passing, tmp_path):  # noqa: F811
    _sealed, result, body, _published = passing
    # The passing IOS run, stripped of its proof and envelope, with its rows relabeled to
    # an action that does not use the rule. Paths, obligations and observations are kept.
    stripped = {key: value for key, value in body.items() if key not in ("proof", "envelope")}
    relabeled = replace(result, coverage=[{**row, "action": "example.collection.legacy"} if row["action"] == GLOBAL else dict(row)
                                          for row in result.coverage])
    assert verified(relabeled.coverage) and not any(row["action"] == GLOBAL for row in relabeled.coverage)
    public = artifact.recomputed_result(relabeled, stripped)
    assert public["reading"] == {"contract": "legacy", "anchored": False,
                                 "coverage": legacy_view(relabeled.coverage), "notice": planning.LEGACY_OFFLINE}
    assert not verified(public["reading"]["coverage"])
    # Writing it keeps the bytes it was given; the reading is apart from them.
    written = artifact.write(tmp_path / "evidence", "run-relabeled", relabeled, stripped, runtime={})
    assert written.reading == public["reading"]
    assert json.loads(written.path.read_text())["coverage"] == relabeled.coverage


def test_a_legacy_artifact_read_offline_shows_no_verified_row_and_keeps_its_labels_with_the_capture(
        monkeypatch, tmp_path):
    install(monkeypatch)
    flow = run_flow(monkeypatch, tmp_path, UP)
    sealed, result = flow.sealed, flow.result
    assert flow.enforced == result.status == "PASS" and flow.plan.proof is None and verified(result.coverage)
    body, _counts = deciding.build_body_and_counts(sealed, flow.fragments)
    offline = artifact.recomputed_result(result, body)
    assert offline["reading"] == {"contract": "legacy", "anchored": False,
                                  "coverage": legacy_view(result.coverage), "notice": planning.LEGACY_OFFLINE}
    shown = planning.read_plan(sealed)
    assert shown == {"contract": "legacy", "anchored": False, "coverage": legacy_view(sealed["coverage"]),
                     "notice": planning.LEGACY_OFFLINE}
    # Decide and enforce read with the sealed capture: run_actions saw enforce pass, and
    # the stored verdict and evidence file keep their verified rows.
    run = spool.current_run()
    evidence = deciding.load_sealed(run)
    assert evidence.problems == [] and evidence.capture is not None
    online = artifact.recomputed_result(result, body, capture=evidence.capture)
    assert "reading" not in online
    stored = spool.read_document(run, "verdict")
    assert all(stored[key] == value for key, value in json.loads(json.dumps(online)).items())
    assert json.loads(Path(flow.published["converg_evidence_path"]).read_text())["coverage"] == result.coverage
    assert planning.read_plan(evidence.plan, capture=evidence.capture) == {
        "contract": "legacy", "anchored": True, "coverage": sealed["coverage"], "notice": None}
    # The capture was checked for this plan, not for another one.
    other = plan_of([bgp_task(1, "eos-01", "10.100.0.1", "65001", "65002")])
    with pytest.raises(planning.PlanIntegrityError, match="another plan"):
        planning.read_plan(other, capture=evidence.capture)


def test_a_proof_artifact_read_offline_is_not_anchored(passing):  # noqa: F811
    sealed, result, body, _published = passing
    public = artifact.recomputed_result(result, body)
    assert public["reading"] == {"contract": proof.PROOF_VERSION, "anchored": False,
                                 "coverage": result.coverage, "notice": planning.PROOF_OFFLINE}
    assert verified(public["reading"]["coverage"])
    assert planning.read_plan(sealed)["anchored"] is False


def test_a_row_the_proof_section_does_not_resolve_is_not_shown_verified_offline(monkeypatch):
    probe = {**probe_task(monkeypatch, "ios-01", "cisco.ios.ios"), "sequence": 2}
    document = plan_of([vrfs(1, entry("BLUE", rd="1:1")), probe])
    rows = document["coverage"]
    assert verified([row for row in rows if row["sequence"] == 2])
    shown = planning.read_plan(document)
    assert (shown["contract"], shown["anchored"], shown["notice"]) == (proof.PROOF_VERSION, False,
                                                                       planning.PROOF_OFFLINE)
    assert [row for row in shown["coverage"] if row["sequence"] == 1] == [row for row in rows if row["sequence"] == 1]
    assert shown["coverage"] == [row if row["sequence"] == 1 else legacy_view([row])[0] for row in rows]


@pytest.mark.parametrize("section", ["version_only", "unknown_version"])
def test_an_incomplete_or_unknown_proof_section_is_refused_offline(passing, section):  # noqa: F811
    sealed, result, body, _published = passing
    edited, document = deepcopy(body), deepcopy(sealed)
    if section == "version_only":
        edited["proof"] = {"version": proof.PROOF_VERSION}
        document["proof"] = {"version": proof.PROOF_VERSION}
    else:
        edited["proof"]["version"] = "converg.proof.v9"
        document["proof"]["version"] = "converg.proof.v9"
    with pytest.raises(artifact.ArtifactError):
        artifact.recomputed_result(result, edited)
    with pytest.raises(planning.PlanIntegrityError):
        planning.read_plan(redigest(document))


def test_only_a_source_that_matches_the_sealed_stream_gives_the_capture(tmp_path):
    run = sealed_run(tmp_path / "matched", vrfs(1, entry("BLUE", rd="1:1")))
    assert deciding.load_sealed(run).capture is not None
    spool.close_run()
    # A writer the plan cannot place: the source does not match, so nothing is vouched for.
    run = sealed_run(tmp_path / "unmatched", vrfs(1, entry("BLUE", rd="1:1")),
                     on("ios-09", vrfs(2, entry("GREEN", rd="3:3"))))
    evidence = deciding.load_sealed(run)
    assert evidence.problems and evidence.capture is None
    assert deciding.load_evidence(run) == tuple(evidence[:3])
    spool.close_run()


def changed(rows, change):
    """The planned coverage with one row changed, keeping its task sequence."""
    rows = deepcopy(rows)
    written = next(row for row in rows if row["sequence"] == 1 and row["path"] is not None
                   and row["disposition"] == "verified")
    if change == "device":
        written["device"] = "ios-99"
    elif change == "path":
        written["path"] = written["path"] + "_other"
    elif change == "unclaimed_to_verified":
        row = next(row for row in rows if row["sequence"] == 1 and row["disposition"] == "unclaimed")
        row.update(disposition="verified", reason=None)
    else:
        rows.append(dict(written))
    return rows


@pytest.mark.parametrize("change", ["device", "path", "unclaimed_to_verified", "duplicate"])
def test_the_reader_publishes_only_the_planned_coverage(change):
    document = plan_of([vrfs(1, entry("BLUE", rd="1:1", vnet={"tag": 7}))])
    rows = document["coverage"]
    published = changed(rows, change)
    assert published != rows and all(row["sequence"] == 1 for row in published)
    with pytest.raises(planning.PlanIntegrityError, match="planned coverage"):
        planning.reading(document, coverage=published)
    for status in ("PASS", "FAIL"):
        with pytest.raises(planning.PlanIntegrityError, match="planned coverage"):
            planning.reading(document, status=status, coverage=published)
    # The planned coverage reads, and so does no coverage for a decision that did not pass.
    assert planning.reading(document, status="PASS", coverage=rows) == planning.reading(document)
    assert planning.reading(document, status="FAIL", coverage=[])["coverage"] == []
    with pytest.raises(planning.PlanIntegrityError, match="planned coverage"):
        planning.reading(document, status="PASS", coverage=[])
