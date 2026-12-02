# SPDX-License-Identifier: GPL-3.0-or-later
"""Only the checked source load issues a capture receipt, and it vouches for one document.

`deciding.load_sealed` issues the receipt after the plan's source matched the sealed task
stream and the plan passed its own check for this run. The receipt keeps the checked run,
the seal and the plan's digest. A reader given one accepts only that exact plan, or the
evidence view of it: the proof and source, the coverage, the intents, the obligations and
the planned envelope. Evidence may still publish no coverage for a decision that did not
pass. A receipt made or copied by hand vouches for nothing.
"""
import copy
import json
from copy import deepcopy
from dataclasses import replace
from pathlib import Path

import pytest
from ansible_collections.converg.verify.plugins.plugin_utils import (
    artifact,
    deciding,
    planning,
    spool,
)
from test_vrf_artifact_proof import passing  # noqa: F401
from test_vrf_categories import captures, clean_spool, global_args, run_actions, task  # noqa: F401
from test_vrf_leaf_rule import GLOBAL, LEGACY, redigest

ROOT = Path(__file__).resolve().parents[2]
NOT_ISSUED = "the capture receipt was not issued by the sealed source check"
ANOTHER = "the sealed capture was checked for another plan"


@pytest.fixture
def legacy(monkeypatch, tmp_path):
    """A passing EOS VRF global run, an action without a proof section."""
    plan, fragment, result, _published = run_actions(
        monkeypatch, tmp_path, task("eos", "vrf_global", global_args("eos")), captures("eos"))
    assert result.status == "PASS" and plan.proof is None
    sealed = json.loads(json.dumps({**plan.to_dict(), "digest": plan.digest()}))
    body, _counts = deciding.build_body_and_counts(sealed, [fragment])
    return sealed, result, body


def issued():
    """The anchored inputs of the current run and the receipt decide and enforce read with."""
    evidence = deciding.load_sealed(spool.current_run())
    assert evidence.problems == [] and evidence.capture is not None
    return evidence


def forge(real, how):
    if how == "copy":
        return copy.copy(real)
    if how == "deepcopy":
        return copy.deepcopy(real)
    if how == "new":
        return planning.SealedCapture()
    if how == "alias":
        # A subclass whose hash and equality copy the genuine receipt's.
        class Alias(planning.SealedCapture):
            def __hash__(self):
                return hash(real)

            def __eq__(self, other):
                return other is real or other is self

        return Alias()
    # Every field of the genuine receipt, set on a new instance.
    fake = object.__new__(type(real))
    for name, value in getattr(real, "__dict__", {}).items():
        object.__setattr__(fake, name, value)
    return fake


def stripped(body):
    return {key: value for key, value in body.items() if key not in ("proof", "envelope")}


# Each VRF global action relabeled to the older VRF action of its vendor.
RELABEL = {GLOBAL: LEGACY, "arista.eos.eos_vrf_global": "arista.eos.eos_vrf"}


def relabeled(result):
    return replace(result, coverage=[{**row, "action": RELABEL.get(row["action"], row["action"])}
                                     for row in result.coverage])


def readers(directory, run_id):
    """Every artifact entry point that takes a receipt, as one call each."""
    return {
        "read": lambda decision, body, capture: artifact.read(decision, body, capture=capture),
        "write": lambda decision, body, capture: artifact.write(directory, run_id, decision, body, runtime={},
                                                                capture=capture),
        "recomputed_result": lambda decision, body, capture: artifact.recomputed_result(decision, body,
                                                                                        capture=capture),
    }


def refused_by_every_reader(directory, run_id, decision, body, capture, because):
    for name, call in readers(directory, run_id).items():
        with pytest.raises(artifact.ArtifactError, match=because):
            call(decision, body, capture)
        assert not any(directory.glob("*")), name


@pytest.mark.parametrize("how", ["copy", "deepcopy", "fields", "new", "alias"])
def test_a_receipt_made_by_hand_vouches_for_nothing(passing, tmp_path, how):  # noqa: F811
    _sealed, result, body, _published = passing
    evidence = issued()
    fake = forge(evidence.capture, how)
    with pytest.raises(planning.PlanIntegrityError, match=NOT_ISSUED):
        planning.read_plan(evidence.plan, capture=fake)
    run_id = spool.current_run().token
    # Not for the proof-stripped, relabeled copy, and not even for the checked evidence.
    refused_by_every_reader(tmp_path / "evidence", run_id, relabeled(result), stripped(body), fake, NOT_ISSUED)
    refused_by_every_reader(tmp_path / "evidence", run_id, result, body, fake, NOT_ISSUED)


def test_the_genuine_receipt_refuses_the_proof_stripped_relabeled_copy(passing, tmp_path):  # noqa: F811
    _sealed, result, body, _published = passing
    evidence = issued()
    edited = deepcopy(evidence.plan)
    del edited["proof"]
    edited["coverage"] = relabeled(replace(result, coverage=edited["coverage"])).coverage
    edited = redigest(edited)
    # The plan check accepts this legacy shape; only the receipt tells it apart.
    planning.verify_plan(edited)
    assert edited["intents"] == evidence.plan["intents"] and edited["obligations"] == evidence.plan["obligations"]
    with pytest.raises(planning.PlanIntegrityError, match=ANOTHER):
        planning.read_plan(edited, capture=evidence.capture)
    assert artifact.recomputed_result(relabeled(result), stripped(body))["reading"]["anchored"] is False
    refused_by_every_reader(tmp_path / "evidence", spool.current_run().token, relabeled(result), stripped(body),
                            evidence.capture, ANOTHER)


def other_source(section):
    """The same kept writer from another capture: the same task, other line and stream digests."""
    section = deepcopy(section)
    section["source"]["capture"]["tasks_sha256"] = "0" * 64
    for item in section["source"]["records"]:
        item["sha256"] = "1" * 64
    return section


def other_run(token):
    return token[:-1] + ("0" if token[-1] != "0" else "1")


@pytest.mark.parametrize("part", ["source", "run"])
def test_a_proof_plan_that_differs_only_in_one_part_is_refused(passing, part):  # noqa: F811
    _sealed, _result, _body, _published = passing
    evidence = issued()
    edited = deepcopy(evidence.plan)
    if part == "source":
        edited["proof"] = other_source(edited["proof"])
    else:
        edited["run_id"] = other_run(edited["run_id"])
    edited = redigest(edited)
    planning.verify_plan(edited)
    assert planning.read_plan(edited)["anchored"] is False
    with pytest.raises(planning.PlanIntegrityError, match=ANOTHER):
        planning.read_plan(edited, capture=evidence.capture)


def moved(rows):
    """The coverage with one leaf row of the task moved to another device."""
    rows = deepcopy(rows)
    row = next(row for row in rows if row["path"] is not None)
    row["device"] = "eos-99"
    return rows


@pytest.mark.parametrize("part", ["coverage", "run"])
def test_a_legacy_plan_that_differs_only_in_one_part_is_refused(legacy, part):
    _sealed, _result, _body = legacy
    evidence = issued()
    edited = deepcopy(evidence.plan)
    if part == "coverage":
        edited["coverage"] = moved(edited["coverage"])
    else:
        # The unchanged plan copied under another run, with a fresh digest.
        edited["run_id"] = other_run(edited["run_id"])
    edited = redigest(edited)
    planning.verify_plan(edited)
    assert edited["intents"] == evidence.plan["intents"] and edited["obligations"] == evidence.plan["obligations"]
    with pytest.raises(planning.PlanIntegrityError, match=ANOTHER):
        planning.read_plan(edited, capture=evidence.capture)


def test_evidence_that_differs_only_in_its_source_is_refused(passing, tmp_path):  # noqa: F811
    _sealed, result, body, _published = passing
    evidence = issued()
    edited = {**body, "proof": other_source(body["proof"])}
    assert artifact.recomputed_result(result, edited)["reading"]["anchored"] is False
    refused_by_every_reader(tmp_path / "evidence", spool.current_run().token, result, edited, evidence.capture,
                            ANOTHER)


def test_legacy_evidence_that_differs_only_in_its_coverage_is_refused(legacy, tmp_path):
    _sealed, result, body = legacy
    evidence = issued()
    edited = replace(result, coverage=moved(result.coverage))
    assert artifact.recomputed_result(edited, body)["reading"]["anchored"] is False
    refused_by_every_reader(tmp_path / "evidence", spool.current_run().token, edited, body, evidence.capture,
                            "does not publish the planned coverage")


@pytest.mark.parametrize("kind", ["proof", "legacy"])
def test_evidence_written_for_another_run_is_refused(request, tmp_path, kind):
    result, body = request.getfixturevalue("passing" if kind == "proof" else kind)[1:3]
    evidence = issued()
    with pytest.raises(artifact.ArtifactError, match=ANOTHER):
        artifact.write(tmp_path / "evidence", other_run(spool.current_run().token), result, body, runtime={},
                       capture=evidence.capture)
    assert not any((tmp_path / "evidence").glob("*"))


@pytest.mark.parametrize("kind", ["proof", "legacy"])
def test_the_checked_plan_and_its_evidence_still_read_with_the_receipt(request, tmp_path, kind):
    sealed, result, body = request.getfixturevalue("passing" if kind == "proof" else kind)[:3]
    run = spool.current_run()
    evidence = issued()
    seal = spool.read_anchored(run, "seal")
    assert (evidence.capture.run_id, evidence.capture.plan_digest) == (run.token, sealed["digest"])
    assert evidence.capture.seal == {"record_count": seal["record_count"], "tasks_sha256": seal["tasks_sha256"]}
    contract = "legacy" if kind == "legacy" else sealed["proof"]["version"]
    anchored = {"contract": contract, "anchored": True, "coverage": result.coverage, "notice": None}
    assert planning.read_plan(evidence.plan, capture=evidence.capture) == {**anchored, "coverage": sealed["coverage"]}
    assert artifact.read(result, body, capture=evidence.capture)[1] == anchored
    assert "reading" not in artifact.recomputed_result(result, body, capture=evidence.capture)
    written = artifact.write(tmp_path / "evidence", run.token, result, body, runtime={}, capture=evidence.capture)
    assert written.reading == anchored
    # Without the receipt the same documents give the offline reading.
    assert planning.read_plan(evidence.plan)["anchored"] is False
    assert artifact.recomputed_result(result, body)["reading"]["anchored"] is False


@pytest.mark.parametrize("kind", ["proof", "legacy"])
def test_a_failed_decision_may_publish_no_coverage_but_never_other_labels(request, tmp_path, kind):
    sealed, result, body = request.getfixturevalue("passing" if kind == "proof" else kind)[:3]
    evidence = issued()
    # A decision that did not pass, with no coverage, as reconcile gives one.
    failed = deciding.reconcile(sealed, [], run_id=other_run(sealed["run_id"]))
    assert failed.status == "FAIL" and failed.coverage == []
    shown = artifact.read(failed, body, capture=evidence.capture)[1]
    assert (shown["anchored"], shown["coverage"]) == (True, [])
    assert relabeled(result).coverage != result.coverage
    for coverage in (relabeled(result).coverage, moved(result.coverage)):
        with pytest.raises(artifact.ArtifactError, match="is not the planned coverage"):
            artifact.read(replace(failed, coverage=coverage), body, capture=evidence.capture)


def test_only_the_sealed_source_load_issues_a_receipt():
    callers = {path.relative_to(ROOT).as_posix() for path in (ROOT / "plugins").rglob("*.py")
               if "_issue_capture(" in path.read_text()}
    assert callers == {"plugins/plugin_utils/planning.py", "plugins/plugin_utils/deciding.py"}
    source = (ROOT / "plugins/plugin_utils/deciding.py").read_text()
    loader = source[source.index("def load_sealed("):source.index("\nMISMATCH =")]
    assert source.count("_issue_capture(") == loader.count("_issue_capture(") == 1


def test_a_receipt_is_issued_only_for_a_plan_that_passes_its_own_check_for_the_run(passing):  # noqa: F811
    run = spool.current_run()
    evidence = issued()
    seal, records = spool.read_anchored(run, "seal"), spool.read_tasks(run)
    problems, receipt = planning._issue_capture(run.token, evidence.plan, seal, records)
    assert problems == [] and receipt is not None and receipt is not evidence.capture
    # The same matching source, but the plan of another run, or a plan whose digest fails.
    assert planning._issue_capture(other_run(run.token), evidence.plan, seal, records) == ([], None)
    assert planning._issue_capture(run.token, {**evidence.plan, "digest": "0" * 64}, seal, records) == ([], None)
    # A source that does not match gives its problems and no receipt.
    problems, receipt = planning._issue_capture(run.token, evidence.plan, {**seal, "tasks_sha256": "0" * 64},
                                                records)
    assert problems and receipt is None


def test_a_legacy_plan_without_intents_reads_as_its_evidence_body_holds_it(legacy):
    _sealed, result, _body = legacy
    run = spool.current_run()
    evidence = issued()
    edited = redigest({key: value for key, value in evidence.plan.items() if key != "intents"})
    planning.verify_plan(edited, run_id=run.token)
    problems, receipt = planning._issue_capture(run.token, edited, spool.read_anchored(run, "seal"),
                                                spool.read_tasks(run))
    assert problems == [] and receipt is not None
    view = {"coverage": result.coverage, "intents": [], "obligations": edited["obligations"]}
    shown = planning.reading(view, status="PASS", coverage=result.coverage, capture=receipt, run_id=run.token)
    assert (shown["anchored"], shown["coverage"]) == (True, result.coverage)
    with pytest.raises(planning.PlanIntegrityError, match=ANOTHER):
        planning.reading({**view, "intents": evidence.plan["intents"]}, status="PASS", coverage=result.coverage,
                         capture=receipt)
