"""A passing scope cannot be selected by outcome."""
from copy import deepcopy
from dataclasses import replace

import pytest
from ansible.errors import AnsibleError
from ansible_collections.converg.verify.plugins.plugin_utils import artifact, preservation, verdict
from test_deciding import action, enforce_action, stored_run
from test_preservation import integrated, observation, report


def unknown_report():
    obs = observation().to_dict()
    obs["value"]["neighbors"]["10.100.0.3"]["age"]["certified"] = False
    obs["sample_values"] = [deepcopy(obs["value"])]
    from ansible_collections.converg.verify.plugins.plugin_utils.records import Observation
    return report(Observation(**obs))


@pytest.mark.parametrize("reason", ["failed", "refuted", "unhealthy", "operator_waiver", None, ""])
def test_exclusion_reason_is_closed(reason):
    result = unknown_report()
    result["findings"][0]["exclusion_reason"] = reason
    with pytest.raises(ValueError, match="exclusion reason must describe evidence availability"):
        preservation.validate_result(result, "PASS", [])


def test_refuted_finding_cannot_be_excluded():
    result = report(observation("Idle", 5))
    result["findings"][0].update(in_scope=False, exclusion_reason="no_certified_age_witness")
    with pytest.raises(ValueError, match="refuted findings cannot be excluded"):
        preservation.validate_result(result, "FAIL", ["PRESERVATION_REFUTED"])


@pytest.mark.parametrize("reason", sorted(preservation.REASON_TEXT))
def test_refuted_witness_cannot_be_relabeled_unknown(reason):
    result = report(observation("Idle", 5))
    result["findings"][0].update(status="UNKNOWN", in_scope=False, exclusion_reason=reason)
    result["counts"].update(refuted=0, unknown=1)
    with pytest.raises(ValueError, match="contradicts its retained witness"):
        preservation.validate_result(result, "PASS", [])


@pytest.mark.parametrize("seconds,status", [(5, "REESTABLISHED"), (16, "REESTABLISHED"),
                                          (17, "UNKNOWN"), (24, "UNKNOWN"), (25, "PRESERVED")])
def test_reestablishment_requires_strict_upper_bound(seconds, status):
    result = report(observation(seconds=seconds))
    item = result["findings"][0]
    assert item["status"] == status
    assert result["counts"][status.lower()] == 1
    assert item["in_scope"] is (status != "UNKNOWN")
    if status == "REESTABLISHED":
        assert item["claim"] == "established_during_window"
        assert item["healthy_at_start"] == "UNKNOWN"
        assert "not Established at some point inside it" in item["detail"]
        assert "Whether it was healthy before the change" in item["detail"]


def test_reestablished_fleet_is_visible_and_not_excluded():
    decision, _, _ = integrated(seconds=5)
    assert decision.status == "PASS"
    assert decision.preservation["counts"] == {
        "preserved": 0, "reestablished": 1, "unknown": 0, "refuted": 0}
    assert decision.preservation["findings"][0]["exclusion_reason"] is None
    assert "1 re-established during the change window" in decision.summary
    assert "not Established at some point inside it" in decision.summary
    assert "does not distinguish a flap from recovery" in decision.summary
    assert "0 sessions" in decision.summary


@pytest.mark.parametrize("enabled", [True, False])
def test_scope_is_in_public_artifact_and_summary(tmp_path, enabled):
    import json
    decision, plan, frag = integrated(enabled=enabled)
    body = {"intent": [], "obligations": plan["obligations"], "observations": frag["observations"]}
    written = artifact.write(tmp_path, "scoped", decision, body, {})
    public = artifact.public_result("scoped", decision, written,
                                    {"tasks": 1, "obligations": 1, "observations": 1})
    evidence = json.loads(written.path.read_text())
    assert public["scope"] == evidence["result"]["scope"] == decision.scope
    assert verdict.scope_text(public["scope"]) in public["summary"]
    assert public["scope"]["intent"]["obligations"] == ["aaaaaaaaaaaaaaaa"]
    assert "ipv4 unicast (default vrf)" in public["summary"]
    for hole in ("deletions", "other cells", "other devices"):
        assert hole in public["summary"]


def test_early_failure_still_has_scope():
    decision = verdict.decide([], [], [("INTEGRITY_FAILED", "no trusted plan")])
    assert decision.status == "FAIL"
    assert "0/0 obligations proven" in decision.summary
    assert "preservation not evaluated" in decision.summary
    verdict.validate_scope(decision.scope, decision.summary, None, "FAIL")


@pytest.mark.parametrize("part", ["scope", "summary", "warning", "policy"])
def test_enforce_rejects_scope_or_warning_removal(tmp_path, monkeypatch, part):
    decision, _, _ = integrated(seconds=5)
    record = {"status": decision.status, "summary": decision.summary, "scope": decision.scope,
              "failure_codes": decision.codes, "preservation": decision.preservation}
    if part == "warning":
        record["summary"] = record["summary"].replace("1 re-established", "0 re-established")
    else:
        record.pop({"policy": "preservation"}.get(part, part))
    stored_run(tmp_path, record)
    with pytest.raises(AnsibleError):
        action(enforce_action, monkeypatch).run()


@pytest.mark.parametrize("part", ["reason", "refuted", "relabel", "counts", "holes"])
def test_enforce_independently_rejects_tampered_policy(tmp_path, monkeypatch, part):
    decision, _, _ = integrated("Idle", 5)
    if part == "reason":
        decision, _, _ = integrated(seconds=24)
        decision.preservation["findings"][0]["exclusion_reason"] = "failed"
    elif part == "refuted":
        decision.preservation["findings"][0].update(
            in_scope=False, exclusion_reason="no_certified_age_witness")
    elif part == "relabel":
        decision.preservation["findings"][0].update(
            status="UNKNOWN", in_scope=False, exclusion_reason="no_certified_age_witness")
        decision.preservation["counts"].update(refuted=0, unknown=1)
    elif part == "counts":
        decision.preservation["counts"]["refuted"] = 0
    else:
        decision.preservation["open"] = []
    stored_run(tmp_path, {"status": "FAIL", "summary": decision.summary,
                         "scope": decision.scope, "failure_codes": decision.codes,
                         "preservation": decision.preservation})
    # Audit mode must also reject corrupt policy evidence.
    with pytest.raises(AnsibleError):
        action(enforce_action, monkeypatch, args={"mode": "audit"}).run()


def test_artifact_rejects_scope_removal(tmp_path):
    decision, plan, frag = integrated()
    object.__setattr__(decision, "scope", None)
    with pytest.raises(artifact.ArtifactError, match="scope"):
        artifact.write(tmp_path, "test", decision,
                       {"intent": [], "obligations": plan["obligations"],
                        "observations": frag["observations"]}, {})


def test_failed_intent_is_never_removed_from_scope():
    decision, _, _ = integrated()
    failed = replace(decision.findings[0], status="failed", code="STATE_MISMATCH", detail="bad")
    decision = replace(decision, status="FAIL", codes=["STATE_MISMATCH"], findings=[failed])
    assert decision.scope["intent"]["obligations"] == [failed.obligation_id]
    assert decision.scope["intent"]["proven"] == []
    with pytest.raises(ValueError, match="every intent obligation"):
        verdict.validate_scope(decision.scope, decision.summary, decision.preservation, "PASS")


def test_enforce_requires_explicit_policy_even_with_matching_scope(tmp_path, monkeypatch):
    decision, _, _ = integrated()
    decision = replace(decision, preservation=None)
    stored_run(tmp_path, {"status": decision.status, "summary": decision.summary,
                         "scope": decision.scope, "failure_codes": []})
    with pytest.raises(AnsibleError, match="explicit preservation policy evidence"):
        action(enforce_action, monkeypatch).run()


@pytest.mark.parametrize("part,message", [
    ("membership", "explicit scope membership"),
    ("in_scope_reason", "in-scope findings cannot carry exclusions"),
    ("unknown_in_scope", "unknown findings cannot claim proof"),
    ("observed_excluded", "observed outcomes cannot be excluded"),
    ("no_witness", "no certified window witness"),
    ("bounds", "alters its witness bounds"),
])
def test_scope_and_witness_guards(part, message):
    result = unknown_report() if part == "unknown_in_scope" else report()
    item = result["findings"][0]
    if part == "membership":
        item["in_scope"] = 1
    elif part == "in_scope_reason":
        item["exclusion_reason"] = "no_certified_age_witness"
    elif part == "unknown_in_scope":
        item.update(in_scope=True, exclusion_reason=None)
    elif part == "observed_excluded":
        item.update(in_scope=False, exclusion_reason="no_certified_age_witness")
    elif part == "no_witness":
        item["evidence"]["age"]["certified"] = False
    else:
        item["evidence"]["age_bounds_seconds"] = [999, 1000]
    with pytest.raises(ValueError, match=message):
        preservation.validate_result(result, "PASS", [])


@pytest.mark.parametrize("part", ["intent", "preservation"])
def test_scope_cannot_change_domain(part):
    decision, _, _ = integrated()
    scope = deepcopy(decision.scope)
    if part == "intent":
        scope["intent"]["domain"] = "all routing state"
    else:
        scope["preservation"] = "all sessions preserved"
    summary = "all good; scope: " + verdict.scope_text(scope)
    with pytest.raises(ValueError):
        verdict.validate_scope(scope, summary, decision.preservation, "PASS")


def test_long_failure_keeps_full_scope_and_reestablished_warning():
    decision, _, _ = integrated(seconds=5)
    decision = replace(decision, status="FAIL", codes=["INTEGRITY_FAILED"],
                       summary="INTEGRITY_FAILED: " + "long diagnostic " * 100)
    assert len(decision.summary) == 1024
    assert "1 re-established during the change window" in decision.summary
    assert decision.summary.endswith("; scope: " + verdict.scope_text(decision.scope))
    verdict.validate_scope(decision.scope, decision.summary, decision.preservation, "FAIL")


def test_vacuous_preservation_does_not_claim_health():
    decision, _, _ = integrated("Idle", 100)
    assert decision.status == "PASS"
    assert "1 vacuous: not Established throughout the window" in decision.summary
    assert decision.preservation["findings"][0]["healthy_at_start"] == "REFUTED"
