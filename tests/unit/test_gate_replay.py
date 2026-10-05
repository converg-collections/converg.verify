"""The stored verdict must be the verdict produced by the retained evidence."""
import json
from copy import deepcopy
from dataclasses import replace

import pytest
from ansible.errors import AnsibleError
from ansible_collections.converg.verify.plugins.plugin_utils import (
    artifact,
    categories,
    deciding,
    preservation,
    spool,
    verdict,
)
from support.ledger import anchor_run
from test_deciding import action, decide_action, decided_run, enforce_action, fragment
from test_preservation import integrated
from test_preservation_categories import probe, redirected_refutation  # noqa: F401

pytestmark = pytest.mark.usefixtures("synthetic_negative_witness")

MISMATCH = "stored converg verdict does not match the evidence"


def rewrite_verdict(run, record):
    (run.path / "verdict.json").write_text(json.dumps(record))
    anchor_run(run)


def assert_refused(run, record, monkeypatch):
    """Verify older checks accept the claim before checking the evidence gate."""
    plan = spool.read_document(run, "plan")
    preservation.validate_result(record["preservation"], record["status"], record["failure_codes"])
    verdict.validate_scope(record["scope"], record["summary"], record["preservation"],
                           record["status"], plan=plan)
    evidence = {path: path.read_bytes() for path in run.path.glob("*.json")
                if path.name == "plan.json" or path.name.startswith("observations_")}
    rewrite_verdict(run, record)
    expected = MISMATCH if "artifact" in record else "INTEGRITY_FAILED.*evidence"
    with pytest.raises(AnsibleError, match=expected):
        action(enforce_action, monkeypatch).run()
    assert all(path.read_bytes() == contents for path, contents in evidence.items())


def test_enforce_rejects_rewritten_intent_failure(tmp_path, monkeypatch):
    run = decided_run(tmp_path, monkeypatch, fragments=[fragment(state="Idle", samples=0)])
    record = spool.read_document(run, "verdict")
    assert record["status"] == "FAIL"
    assert record["failure_codes"] == ["CONVERGENCE_TIMEOUT"]
    record.update(status="PASS", failure_codes=[])
    intent = record["scope"]["intent"]
    intent["proven"] = list(intent["obligations"])
    for domain in intent["domains"]:
        domain["proven"] = domain["obligations"]
    intent["domain"] = verdict.render_domains(intent["domains"])
    record["summary"] = "intent met; scope: " + verdict.scope_text(record["scope"])
    assert_refused(run, record, monkeypatch)


def publish_forged_preservation(run, record, tmp_path):
    """The copied finding can pass publication while the original read still refutes it."""
    plan = spool.read_document(run, "plan")
    fragments = [spool.read_document(run, path.stem)
                 for path in sorted(run.path.glob("observations_*.json"))]
    decision = deciding.reconcile(plan, fragments, run_id=run.token)
    forged = replace(decision, status="PASS", codes=[], summary="intent met",
                     preservation=record["preservation"])
    body = {"reads": plan["reads"], "intent": plan["intents"], "obligations": plan["obligations"],
            "observations": [obs for frag in fragments for obs in frag["observations"]]}
    written = artifact.write(tmp_path / "forged", run.token, forged, body, {})
    public = artifact.public_result(run.token, forged, written, record["counts"])
    record.update({key: public[key] for key in
                   ("status", "failure_codes", "summary", "scope", "preservation")})
    assert json.loads(written.path.read_text())["observations"] == body["observations"]


def test_enforce_rejects_rewritten_preservation_category(redirected_refutation, tmp_path,  # noqa: F811
                                                       monkeypatch):
    forged, plan, frag = redirected_refutation
    run = decided_run(tmp_path, monkeypatch, plan, [frag])
    record = spool.read_document(run, "verdict")
    assert record["status"] == "FAIL"
    assert record["failure_codes"] == ["PRESERVATION_REFUTED"]
    record["preservation"] = deepcopy(forged.preservation)
    finding = record["preservation"]["findings"][0]
    category = categories.get("probe")
    finding["category"] = category.name
    assert finding["evidence"] == spool.read_document(run, "verdict")["preservation"][
        "findings"][0]["evidence"]
    publish_forged_preservation(run, record, tmp_path)
    assert_refused(run, record, monkeypatch)


@pytest.mark.parametrize("reason", ["unread_cell", "missing_read_timing", "missing_change_start"])
def test_enforce_rejects_rewritten_preservation_availability(tmp_path, monkeypatch, reason):
    _, plan, frag = integrated("Idle", 5)
    run = decided_run(tmp_path, monkeypatch, plan, [frag])
    record = spool.read_document(run, "verdict")
    assert record["status"] == "FAIL"
    assert record["failure_codes"] == ["PRESERVATION_REFUTED"]
    report = record["preservation"]
    finding = report["findings"][0]
    assert finding["status"] == "REFUTED"
    finding.update(status="UNKNOWN", evidence_scope="none", in_scope=False, exclusion_reason=reason)
    report["counts"].update(refuted=0, unknown=1)
    if reason == "unread_cell":
        finding["category"] = None
        finding["evidence"].update(state=None, age=None, fields={})
    elif reason == "missing_read_timing":
        finding["evidence"]["read_timing"] = {}
    else:
        finding["evidence"]["started_monotonic"] = None
    publish_forged_preservation(run, record, tmp_path)
    assert_refused(run, record, monkeypatch)


def test_enforce_compares_the_preservation_report_itself(tmp_path, monkeypatch):
    _, plan, frag = integrated()
    run = decided_run(tmp_path, monkeypatch, plan, [frag])
    record = spool.read_document(run, "verdict")
    original = deepcopy(record)
    evidence = record["preservation"]["findings"][0]["evidence"]
    evidence["age"]["seconds"] += 100
    evidence["age_bounds_seconds"] = [bound + 100 for bound in evidence["age_bounds_seconds"]]
    assert {key for key in record if record[key] != original[key]} == {"preservation"}
    assert_refused(run, record, monkeypatch)


@pytest.mark.parametrize("mode", ["audit", "enforce"])
@pytest.mark.parametrize("enabled", [False, True])
def test_enforce_accepts_genuine_pass(tmp_path, monkeypatch, mode, enabled):
    _, plan, frag = integrated(enabled=enabled)
    run = decided_run(tmp_path, monkeypatch, plan, [frag])
    before = {path: path.read_bytes() for path in run.path.rglob("*") if path.is_file()}
    assert action(enforce_action, monkeypatch, args={"mode": mode}).run()["converg_status"] == "PASS"
    after = {path: path.read_bytes() for path in run.path.rglob("*") if path.is_file()}
    assert after == before


@pytest.mark.parametrize("damage", [None, "plan", "observations"])
def test_enforce_keeps_genuine_fail_and_audit_behavior(tmp_path, monkeypatch, damage):
    run = decided_run(tmp_path, monkeypatch, fragments=[fragment(state="Idle", samples=0)])
    if damage == "plan":
        (run.path / "plan.json").write_text("{")
    elif damage == "observations":
        next(run.path.glob("observations_*.json")).write_text("{")
    if damage is not None:
        for mode in ("enforce", "audit"):
            with pytest.raises(AnsibleError, match="INTEGRITY_FAILED"):
                action(enforce_action, monkeypatch, args={"mode": mode}).run()
        return
    assert action(enforce_action, monkeypatch, args={"mode": "audit"}).run()["converg_status"] == "FAIL"
    with pytest.raises(AnsibleError, match="did not pass.*CONVERGENCE_TIMEOUT"):
        action(enforce_action, monkeypatch).run()


@pytest.mark.parametrize("damage", ["missing", "unreadable"])
def test_enforce_rejects_missing_or_unreadable_fragments(tmp_path, monkeypatch, damage):
    run = decided_run(tmp_path, monkeypatch)
    path = next(run.path.glob("observations_*.json"))
    if damage == "missing":
        path.unlink()
    else:
        path.write_text("{")
    with pytest.raises(AnsibleError, match="INTEGRITY_FAILED.*observations_"):
        action(enforce_action, monkeypatch).run()


@pytest.mark.parametrize("field,value", [
    ("schema_version", "converg.v999"),
    ("affected_devices", []),
    ("vendors", ["arista.eos.eos"]),
    ("counts.obligations", 99),
    ("counts.observations", 99),
    ("summary", "all routing is healthy"),
])
def test_enforce_compares_other_recomputed_fields(tmp_path, monkeypatch, field, value):
    run = decided_run(tmp_path, monkeypatch)
    record = spool.read_document(run, "verdict")
    if field.startswith("counts."):
        record["counts"][field.split(".")[1]] = value
    elif field == "summary":
        record[field] = value + "; scope: " + verdict.scope_text(record["scope"])
    else:
        record[field] = value
    assert_refused(run, record, monkeypatch)


def test_enforce_rejects_extra_verdict_key(tmp_path, monkeypatch):
    run = decided_run(tmp_path, monkeypatch)
    record = spool.read_document(run, "verdict")
    assert record["status"] == "PASS"
    record["note"] = "all good"
    assert_refused(run, record, monkeypatch)


def test_enforce_rejects_extra_counts_key(tmp_path, monkeypatch):
    run = decided_run(tmp_path, monkeypatch)
    record = spool.read_document(run, "verdict")
    assert record["status"] == "PASS"
    record["counts"]["extra"] = 1
    assert_refused(run, record, monkeypatch)


@pytest.mark.parametrize("field", ["artifact", "counts", "counts.tasks"])
def test_enforce_rejects_missing_verdict_keys(tmp_path, monkeypatch, field):
    run = decided_run(tmp_path, monkeypatch)
    record = spool.read_document(run, "verdict")
    if field == "counts.tasks":
        del record["counts"]["tasks"]
    else:
        del record[field]
    assert_refused(run, record, monkeypatch)


def test_enforce_leaves_task_count_value_uncompared(tmp_path, monkeypatch):
    run = decided_run(tmp_path, monkeypatch)
    record = spool.read_document(run, "verdict")
    record["counts"]["tasks"] = 99
    rewrite_verdict(run, record)
    assert action(enforce_action, monkeypatch).run()["converg_status"] == "PASS"


@pytest.mark.parametrize("error", [artifact.ArtifactError, KeyError, TypeError, ValueError])
def test_enforce_refuses_projection_validation_errors(tmp_path, monkeypatch, error):
    decided_run(tmp_path, monkeypatch)

    def invalid(decision, body):
        raise error("invalid projection")

    monkeypatch.setattr(artifact, "recomputed_result", invalid)
    with pytest.raises(AnsibleError, match="^the " + MISMATCH) as failure:
        action(enforce_action, monkeypatch).run()
    assert isinstance(failure.value.__cause__, error)


@pytest.mark.parametrize("consumer", ["decide", "enforce"])
def test_decide_and_enforce_share_loader(tmp_path, monkeypatch, consumer):
    run = decided_run(tmp_path, monkeypatch)
    if consumer == "decide":
        record = spool.read_document(run, "verdict")
        (run.path / "artifacts" / record["artifact"]["filename"]).unlink()
        (run.path / "verdict.json").unlink()

    def unavailable(current):
        assert current == run
        raise spool.SpoolError("shared evidence is unavailable")

    monkeypatch.setattr(deciding, "load_evidence", unavailable)
    module = decide_action if consumer == "decide" else enforce_action
    message = "^shared evidence is unavailable$"
    with pytest.raises(AnsibleError, match=message):
        action(module, monkeypatch).run()
