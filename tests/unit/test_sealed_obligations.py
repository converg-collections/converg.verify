"""A sealed plan must carry exactly the obligations its retained intents derive.

Both boundaries rebuild the obligations from the plan's intents with the rule seal used, and
compare every field except the reads. A resealed plan that drops, adds or changes a claim fails
with INTEGRITY_FAILED. The artifact rebuilds with the sample count the body carries.
"""
import json
from copy import deepcopy
from dataclasses import replace

import pytest
from ansible_collections.converg.verify.plugins.plugin_utils import (
    artifact,
    deciding,
    planning,
    verdict,
)
from ansible_collections.converg.verify.plugins.plugin_utils.categories import bgp
from ansible_collections.converg.verify.plugins.plugin_utils.records import Obligation
from test_bgp_graceful_timer import CLEAR, callback, ios_commands, ios_plan  # noqa: F401
from test_bgp_peer_groups import HOSTS, HOSTVARS, captured
from test_bgp_replaced import (
    EOS,
    FIXTURES,
    IOS,
    POLICY,
    commands,
    global_task,
    observe,
    peer,
    plan_for,
)
from test_deciding import seal

EXTRA = "0123456789abcdef"
RUNTIME = {"ansible_core": "2.18.0", "collection": "converg.verify 0.1.0"}


def body(sealed, fragments):
    return deciding.build_body_and_counts(sealed, fragments)[0]


def detail_reads(sealed):
    return {item["read"] for item in sealed["reads"] if item["read_id"] == bgp.NEIGHBOR_DETAIL_READ}


def resealed(sealed, fragments):
    seal(sealed)
    for fragment in fragments:
        fragment["plan_digest"] = sealed["digest"]
    return sealed, fragments


def ids(sealed, *kinds):
    return [item["obligation_id"] for item in sealed["obligations"] if item["kind"] in kinds]


def drop_both(sealed, fragments):
    """Drop both detail-joined claims, the detail read and its observation; keep the intents."""
    dropped = ids(sealed, *bgp.DETAIL_KINDS)
    reads = detail_reads(sealed)
    sealed["obligations"] = [item for item in sealed["obligations"] if item["obligation_id"] not in dropped]
    sealed["reads"] = [item for item in sealed["reads"] if item["read"] not in reads]
    for fragment in fragments:
        fragment["observations"] = [item for item in fragment["observations"] if item["read"] not in reads]
    return dropped


def drop_one(sealed, fragments):
    dropped = ids(sealed, bgp.NEIGHBOR_NO_SHUTDOWN_LINE)
    sealed["obligations"] = [item for item in sealed["obligations"] if item["obligation_id"] not in dropped]
    return dropped


def add_extra(sealed, fragments):
    (configured,) = [item for item in sealed["obligations"] if item["kind"] == bgp.NEIGHBOR_CONFIGURED]
    sealed["obligations"].append({**deepcopy(configured), "obligation_id": EXTRA})
    return [EXTRA]


def change_expected(sealed, fragments):
    (configured,) = [item for item in sealed["obligations"] if item["kind"] == bgp.NEIGHBOR_CONFIGURED]
    configured["expected"]["remote_as"] = 65099
    # The rows follow the changed expectation, so the plan is consistent with itself.
    configured["rows"] = [row.to_dict() for row in bgp.rows_for(Obligation(**configured))]
    return [configured["obligation_id"]]


def change_samples(sealed, fragments):
    (session,) = [item for item in sealed["obligations"] if item["kind"] == bgp.SESSION_ESTABLISHED]
    session["required_samples"] = None
    return [session["obligation_id"]]


CASES = {
    # A graceful timer runs, so the intact plan fails; without the detail claims it must still fail.
    "drop_both": ("direct_timer", drop_both, "missing"),
    "drop_one": ("no_timer", drop_one, "missing"),
    "extra": ("no_timer", add_extra, "extra"),
    "changed_expected": ("no_timer", change_expected, "changed"),
    "changed_samples": ("no_timer", change_samples, "changed"),
}


@pytest.fixture
def legacy_plan(monkeypatch):
    from support.ledger import legacy_writer

    def build(capture_callback, entry):
        host, action, key = HOSTS["ios"]
        records = captured(capture_callback, [(host, action, {"config": {"as_number": "65001", key: [entry]},
                                                     "state": "merged"})])
        return plan_for(legacy_writer(monkeypatch, records[0]))

    return build


def tampered(capture_callback, name, builder=ios_plan):
    case, change, _word = CASES[name]
    plan = builder(capture_callback, CLEAR)
    sealed, fragments, _ = observe(plan, ios_commands(case))
    sealed, fragments = deepcopy((sealed, fragments))
    changed = change(sealed, fragments)
    return (*resealed(sealed, fragments), changed)


@pytest.mark.parametrize("name", CASES)
def test_traced_bgp_rejects_a_changed_obligation_before_reconciliation(callback, name):  # noqa: F811
    sealed, fragments, _ = tampered(callback, name)
    decision = deciding.reconcile(sealed, fragments)
    assert decision.status == "FAIL"
    assert ("INTEGRITY_FAILED", "sealed plan integrity failed: invalid proof section") in decision.problems
    assert not decision.findings
    with pytest.raises(planning.PlanIntegrityError) as caught:
        planning.verify_plan(sealed)
    assert "stored obligations" in str(caught.value.__cause__)


@pytest.mark.parametrize("name", CASES)
def test_reconcile_refuses_obligations_the_intents_do_not_derive(legacy_plan, callback, name):  # noqa: F811
    sealed, fragments, changed = tampered(callback, name, legacy_plan)
    decision = deciding.reconcile(sealed, fragments)
    assert decision.status == "FAIL"
    assert "INTEGRITY_FAILED" in decision.codes
    details = [detail for code, detail in decision.problems if code == "INTEGRITY_FAILED"]
    word = CASES[name][2]
    for identity in changed:
        assert any(identity in detail and word in detail for detail in details), details
    assert not any("65099" in detail for detail in details)


@pytest.mark.parametrize("name", CASES)
def test_artifact_recomputes_obligations_the_intents_do_not_derive_as_an_integrity_failure(legacy_plan, callback, name):  # noqa: F811
    sealed, fragments, _changed = tampered(callback, name, legacy_plan)
    decision = deciding.reconcile(sealed, fragments)
    result = artifact.recomputed_result(decision, body(sealed, fragments))
    assert result["status"] == "FAIL"
    assert result["failure_codes"][0] == "INTEGRITY_FAILED"


@pytest.mark.parametrize("name", CASES)
def test_artifact_never_carries_the_untampered_result_over_tampered_obligations(legacy_plan, callback, name, tmp_path):  # noqa: F811
    case, _change, word = CASES[name]
    original = legacy_plan(callback, CLEAR)
    sealed, fragments, _ = observe(original, ios_commands(case))
    untampered = deciding.reconcile(sealed, fragments)
    assert "INTEGRITY_FAILED" not in untampered.codes
    tampered_plan, tampered_fragments, changed = tampered(callback, name, legacy_plan)
    evidence = body(tampered_plan, tampered_fragments)
    result = artifact.recomputed_result(untampered, evidence)
    assert result["status"] == "FAIL"
    assert result["failure_codes"][0] == "INTEGRITY_FAILED"
    assert changed[0] in result["summary"] and word in result["summary"]
    assert "65099" not in result["summary"]
    # No finding over obligations that differ from their intents counts as proven.
    intent = result["scope"]["intent"]
    assert intent["obligations"] and intent["proven"] == [] and intent["evidence_scopes"] == []
    assert intent["domains"] and all(domain["proven"] == 0 for domain in intent["domains"])
    assert " 0/" in result["summary"] and "proof_details" not in result
    verdict.validate_scope(result["scope"], result["summary"], result.get("preservation"), result["status"])
    with pytest.raises(artifact.ArtifactError, match="does not report"):
        artifact.write(tmp_path, "run-1", untampered, evidence, RUNTIME)


def test_artifact_writes_the_integrity_failure_and_a_later_recompute_reproduces_it(legacy_plan, callback, tmp_path):  # noqa: F811
    sealed, fragments, _changed = tampered(callback, "drop_one", legacy_plan)
    decision = deciding.reconcile(sealed, fragments)
    assert decision.status == "FAIL" and decision.codes[0] == "INTEGRITY_FAILED"
    evidence, counts = deciding.build_body_and_counts(sealed, fragments)
    written = artifact.write(tmp_path, "run-1", decision, evidence, RUNTIME)
    stored = json.loads(written.path.read_text())
    recomputed = artifact.recomputed_result(decision, evidence)
    assert stored["result"] == {key: recomputed[key] for key in ("status", "summary", "scope", "failure_codes")}
    published = artifact.public_result("run-1", decision, written, {**counts, "tasks": 1})
    # This replay reads offline, without the sealed capture, so it alone carries the reading.
    assert "reading" not in published and recomputed.pop("reading")["anchored"] is False
    assert {key: published[key] for key in recomputed} == recomputed


def test_artifact_rebuilds_with_the_body_sample_count_when_every_claim_lowers_it(monkeypatch, callback):  # noqa: F811
    from support.ledger import legacy_writer

    host, action_name, key = HOSTS["ios"]
    (record,) = captured(callback, [(host, action_name, {"config": {"as_number": "65001", key: [CLEAR]},
                                                         "state": "merged"})])
    plan = planning.build_plan([legacy_writer(monkeypatch, {**record, "host": host})], HOSTVARS, sampling_policy=replace(POLICY, required_samples=3),
                               preservation_enabled=False)
    assert not plan.problems, plan.problems
    plan.run_id, plan.observation_started_at = "bgp-replaced", 0
    sealed, fragments, _ = observe(plan, ios_commands("no_timer"))
    decision = deciding.reconcile(sealed, fragments)
    assert decision.status == "PASS", decision.summary
    evidence = deepcopy(body(sealed, fragments))
    lowered = [item for item in evidence["obligations"] if item["required_samples"] is not None]
    assert lowered and evidence["required_samples"] == sealed["sampling_policy"]["required_samples"] > 1
    for item in lowered:
        item["required_samples"] = 1
    result = artifact.recomputed_result(decision, evidence)
    assert result["status"] == "FAIL" and result["failure_codes"] == ["INTEGRITY_FAILED"]
    assert lowered[0]["obligation_id"] in result["summary"] and "changed" in result["summary"]


def test_artifact_requires_the_sample_count_in_the_body(callback):  # noqa: F811
    plan = ios_plan(callback, CLEAR)
    sealed, fragments, _ = observe(plan, ios_commands("no_timer"))
    decision = deciding.reconcile(sealed, fragments)
    evidence = body(sealed, fragments)
    for value in (None, 0, True, "3"):
        with pytest.raises(artifact.ArtifactError, match="required_samples"):
            artifact.recomputed_result(decision, {**evidence, "required_samples": value})
    with pytest.raises(artifact.ArtifactError):
        artifact.recomputed_result(decision, {key: value for key, value in evidence.items() if key != "required_samples"})


def test_intact_ios_plan_passes_both_boundaries(callback):  # noqa: F811
    plan = ios_plan(callback, CLEAR)
    sealed, fragments, _ = observe(plan, ios_commands("no_timer"))
    decision = deciding.reconcile(sealed, fragments)
    assert decision.status == "PASS", decision.summary
    assert artifact.recomputed_result(decision, body(sealed, fragments))["status"] == "PASS"


@pytest.mark.parametrize("platform", [IOS, EOS])
def test_intact_replaced_plan_passes_both_boundaries(platform):
    vendor = "ios" if platform == IOS else "eos"
    address, remote, local = ("10.100.0.2", 65002, "65001") if platform == IOS else ("10.100.0.1", 65001, "65002")
    plan = plan_for(global_task(platform, local, [peer(address, remote)]))
    sealed, fragments, _ = observe(plan, commands(
        platform, (FIXTURES / f"{vendor}_running_bgp_established.txt").read_text(),
        (FIXTURES / f"{vendor}_bgp_summary_established.{'txt' if platform == IOS else 'json'}").read_text()))
    decision = deciding.reconcile(sealed, fragments)
    assert decision.status == "PASS", decision.summary
    assert artifact.recomputed_result(decision, body(sealed, fragments))["status"] == "PASS"


def float_row(sealed):
    (process,) = [item for item in sealed["obligations"] if item["kind"] == bgp.PROCESS_PRESENT]
    process["rows"][0]["expected"]["value"] = 65001.0
    return process["obligation_id"]


def bool_samples(sealed):
    (session,) = [item for item in sealed["obligations"] if item["kind"] == bgp.SESSION_ESTABLISHED]
    assert session["required_samples"] == 1
    session["required_samples"] = True
    return session["obligation_id"]


@pytest.mark.parametrize("change", [float_row, bool_samples], ids=["float_for_int", "true_for_one"])
def test_a_value_equal_only_in_python_is_a_changed_obligation_at_both_boundaries(legacy_plan, callback, change):  # noqa: F811
    plan = legacy_plan(callback, CLEAR)
    sealed, fragments, _ = observe(plan, ios_commands("no_timer"))
    sealed, fragments = deepcopy((sealed, fragments))
    identity = change(sealed)
    sealed, fragments = resealed(sealed, fragments)
    detail = (f"the sealed obligations differ from their intents: obligation {identity} "
              "is changed from the one the sealed intents derive")
    decision = deciding.reconcile(sealed, fragments)
    assert decision.status == "FAIL" and decision.codes[0] == "INTEGRITY_FAILED"
    assert ("INTEGRITY_FAILED", detail) in decision.problems
    evidence = body(sealed, fragments)
    # The artifact refuses both bodies before it compares; its comparison names the claim too.
    with pytest.raises(artifact.ArtifactError):
        artifact.recomputed_result(decision, evidence)
    assert artifact._sealed_difference(evidence) == detail


def test_a_stored_default_reads_back_as_the_declared_default_only_with_its_json_type():
    from ansible_collections.converg.verify.plugins.plugin_utils import contract as c
    from sealed_plans import ios_neighbor

    intent = ios_neighbor().to_dict()
    # No category declares a number or a boolean default, so this copy of BGP declares zero.
    zero = c.DefaultFill(intent["platform"], 0, "a declared default of zero")
    category = replace(bgp.CATEGORY, attributes=tuple(
        replace(item, defaults=(zero,)) if item.name == "local_as" else item for item in bgp.CATEGORY.attributes))

    def read_back(value):
        stored = deepcopy(intent)
        stored["assertions"] = [{**item, "value": value, "polarity": c.Polarity.DEFAULT.value}
                                if item["attribute"] == "local_as" else item for item in stored["assertions"]]
        (assertion,) = [item for item in c.AssertionSet.from_dict(stored, category).assertions
                        if item.attribute == "local_as"]
        return assertion.value

    assert type(read_back(0)) is int and read_back(0) == 0
    assert read_back(False) is False


def assert_none_proven(scope, summary, findings=None):
    intent = scope["intent"]
    assert intent["obligations"] and intent["proven"] == [] and intent["evidence_scopes"] == []
    assert intent["domains"] and all(domain["proven"] == 0 for domain in intent["domains"])
    assert " 0/" in summary and not any(f" {domain['obligations']}/" in summary for domain in intent["domains"]
                                        if domain["obligations"])
    for item in findings or ():
        assert (item.status, item.code, item.evidence_basis, item.evidence_scope) == (
            "failed", "INTEGRITY_FAILED", "none", "none")
        assert item.detail.startswith("the sealed obligations differ from their intents: ")


@pytest.mark.parametrize("name", CASES)
def test_reconcile_claims_no_obligation_proven_over_obligations_that_differ(legacy_plan, callback, name):  # noqa: F811
    sealed, fragments, _changed = tampered(callback, name, legacy_plan)
    decision = deciding.reconcile(sealed, fragments)
    assert decision.status == "FAIL" and decision.codes[0] == "INTEGRITY_FAILED"
    assert decision.findings
    assert_none_proven(decision.scope, decision.summary, decision.findings)
    verdict.validate_scope(decision.scope, decision.summary, decision.preservation, decision.status, plan=sealed)


def test_a_published_failure_over_obligations_that_differ_claims_none_proven(legacy_plan, callback, tmp_path, monkeypatch):  # noqa: F811
    from ansible_collections.converg.verify.plugins.plugin_utils import spool
    from test_deciding import decided_run

    sealed, fragments, _changed = tampered(callback, "changed_expected", legacy_plan)
    run = decided_run(tmp_path, monkeypatch, sealed, fragments)
    try:
        public = spool.read_document(run, "verdict")
        assert public["status"] == "FAIL" and public["failure_codes"][0] == "INTEGRITY_FAILED"
        assert_none_proven(public["scope"], public["summary"])
        stored = json.loads((run.path / "artifacts" / public["artifact"]["filename"]).read_text())
        assert {key: stored["result"][key] for key in ("summary", "scope")} == {
            key: public[key] for key in ("summary", "scope")}
        plan, retained, problems = deciding.load_evidence(run)
        assert not problems
        recomputed = artifact.recomputed_result(deciding.reconcile(plan, retained, run_id=run.token),
                                                deciding.build_body_and_counts(plan, retained)[0])
        assert {key: recomputed[key] for key in ("status", "summary", "scope")} == {
            key: public[key] for key in ("status", "summary", "scope")}
    finally:
        spool.close_run()


DEEP = "[" * 600 + "]" * 600


def deep_value(plan):
    """A value JSON reads but that recursion cannot walk, in the first claim's expectation."""
    plan["obligations"][0]["expected"]["graceful_timer"] = json.loads(DEEP)


def test_decide_reports_a_plan_value_nested_too_deep_to_walk_as_an_integrity_failure(
        legacy_plan, callback, tmp_path, monkeypatch):  # noqa: F811
    from ansible.errors import AnsibleError
    from ansible_collections.converg.verify.plugins.action import decide
    from ansible_collections.converg.verify.plugins.plugin_utils import observing, spool
    from support.ledger import anchor_run
    from test_deciding import action

    plan = legacy_plan(callback, CLEAR)
    sealed, fragments, _ = observe(plan, ios_commands("no_timer"))
    # Written by hand: a deep copy of the plan would itself recurse too deep.
    run = spool.open_run(base_dir=tmp_path / "spool")
    try:
        spool.seal_run(run)
        sealed = json.loads(json.dumps({**sealed, "run_id": run.token}))
        deep_value(sealed)
        sealed, fragments = resealed(sealed, json.loads(json.dumps(fragments)))
        spool.write_document(run, "plan", sealed)
        for item in fragments:
            spool.write_document(run, observing.observation_document_name(item["device"]), item)
        anchor_run(run)
        with pytest.raises(AnsibleError) as raised:
            action(decide, monkeypatch).run()
    finally:
        spool.close_run()
    assert str(raised.value).startswith("INTEGRITY_FAILED: ")
    assert "[[" not in str(raised.value)


def test_enforce_reports_a_plan_value_nested_too_deep_to_walk_as_an_integrity_failure(
        legacy_plan, callback, tmp_path, monkeypatch):  # noqa: F811
    from ansible.errors import AnsibleError
    from ansible_collections.converg.verify.plugins.plugin_utils import spool
    from support.ledger import anchor_run
    from test_deciding import action, decided_run, enforce_action

    plan = legacy_plan(callback, CLEAR)
    sealed, fragments, _ = observe(plan, ios_commands("no_timer"))
    run = decided_run(tmp_path, monkeypatch, sealed, fragments)
    try:
        assert spool.read_document(run, "verdict")["status"] == "PASS"
        # The stored plan is rewritten and anchored again, so only the replay walks the value.
        stored = json.loads((run.path / "plan.json").read_text())
        deep_value(stored)
        seal(stored)
        (run.path / "plan.json").write_text(json.dumps(stored))
        for path in run.path.glob("observations_*.json"):
            fragment = json.loads(path.read_text())
            fragment["plan_digest"] = stored["digest"]
            path.write_text(json.dumps(fragment))
        anchor_run(run)
        with pytest.raises(AnsibleError) as raised:
            action(enforce_action, monkeypatch).run()
    finally:
        spool.close_run()
    assert str(raised.value).startswith("INTEGRITY_FAILED: ")
    assert "[[" not in str(raised.value)
