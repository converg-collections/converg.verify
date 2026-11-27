import json

import pytest
from ansible_collections.converg.verify.plugins.plugin_utils import (
    artifact,
    bindings,
    evidence_text,
    observing,
    packs,
    planning,
    spool,
    verdict,
)
from ansible_collections.converg.verify.plugins.plugin_utils.categories import bgp
from ansible_collections.converg.verify.plugins.plugin_utils.records import Obligation
from assertion_fixtures import bgp_intent
from read_fixtures import bgp_read, decide_observations, record, substitute_parse
from sealed_plans import sealed, sealed_reads


@pytest.mark.parametrize("name", [
    "configure_bgp_neighbors_on_leaf_switches", "Apply BGP community lists",
    "Configure router bgp", "Configure {{ item.peer }}",
])
def test_ordinary_task_names_produce_writable_failure_evidence(name, tmp_path):
    plan = planning.build_plan([
        {"sequence": 1, "host": "ios-01", "action": "ansible.builtin.shell", "task_name": name, "failed": True},
    ], {"ios-01": {"ansible_network_os": "ios"}})
    document = plan.to_dict()
    decision = decide_observations([], [], plan.problems)
    written = artifact.write(tmp_path, "test", decision,
                             {"intent": [], "obligations": [], "observations": [], "reads": [], "required_samples": 3}, {})
    saved = json.loads(written.path.read_text())
    assert saved["result"]["failure_codes"][0] == "AUTOMATION_FAILED"
    assert "task 1" in saved["problems"][0]["detail"]
    assert document["problems"][0]["detail"] == saved["problems"][0]["detail"]
    if "{" not in name:
        assert name in saved["problems"][0]["detail"]
    else:
        assert "{" not in saved["problems"][0]["detail"]


@pytest.mark.parametrize("raw,forbidden", [
    ("timeout\r\nSee the connection log", "\n"),
    ("unable to connect to socket /home/me/pc/" + "6c1f" * 12, "6c1f" * 12),
    ("password 7 SHORTsecretVALUE", "SHORTsecretVALUE"),
    ("token value " + "GhJkLmNpQrStUvWxYz" * 3, "GhJkLmNpQrStUvWxYz" * 3),
    ("snmp-server community PRIVATEvalue", "PRIVATEvalue"),
    ("router bgp 65001\n neighbor 10.0.0.2 password PRIVATEvalue", "65001"),
    ("failed {{ device.output }}", "{"),
    ("x " * 2000, "x " * 300),
])
@pytest.mark.parametrize("source", ["reader", "pack"])
def test_external_error_is_sanitized_before_spool_and_evidence(monkeypatch, raw, forbidden, source, tmp_path):
    from types import SimpleNamespace

    def broken(*args):
        raise RuntimeError(raw)

    real = packs.for_platform("cisco.ios.ios")
    substitute_parse(monkeypatch, real.platform, broken if source == "pack" else bindings.declared_read(real.platform, "bgp.summary").parse)
    pack = SimpleNamespace(name=real.name, version=real.version)
    intents = [bgp_intent("ios-01", "10.100.0.2", local_as=65001, remote_as=65002, present=True, enabled=True,
                          sources=(1,), cell=bgp.CELL)]
    derived = sealed(intents)
    (item,) = [claim for claim in derived if claim.kind == bgp.SESSION_ESTABLISHED]
    observations, samples = observing.observe_device(
        "ios-01", pack, [item.to_dict()], broken if source == "reader" else lambda *args: "",
        reads=[bgp_read()], policy=planning.SamplingPolicy(initial_delay=0, deadline=0),
    )
    error = observations[0].error
    assert forbidden not in error
    assert len(error) <= evidence_text.MAX_MESSAGE
    assert "\r" not in error and "\n" not in error
    assert evidence_text.UNSAFE_MESSAGE.search(error) is None
    assert samples == 0
    spool.close_run()
    run = spool.open_run(base_dir=tmp_path / "spool")
    try:
        spool.write_document(run, "observations", {"observations": [o.to_dict() for o in observations]})
        stored_error = spool.read_document(run, "observations")["observations"][0]["error"]
        assert stored_error == error
        decision = decide_observations(derived, observations, [])
        written = artifact.write(tmp_path / "artifacts", "test", decision, {
            "intent": [intent.to_dict() for intent in intents],
            "reads": [read.to_dict() for read in sealed_reads(intents)],
            "obligations": [claim.to_dict() for claim in derived],
            "observations": [o.to_dict() for o in observations], "required_samples": 3,
        }, {})
        assert json.loads(written.path.read_text())["observations"][0]["error"] == error
    finally:
        spool.close_run()


@pytest.mark.parametrize("raw", ["password shortvalue", "router bgp 65001", "snmp-server community x",
                                  "raw\noutput", "{{ raw }}", "6c1f" * 12, "GhJkLmNpQrStUvWxYz" * 3])
def test_writer_still_refuses_unsanitized_external_text(raw, tmp_path):
    decision = verdict.Verdict("FAIL", "OBSERVATION_FAILED: " + raw,
                               ["OBSERVATION_FAILED"])
    with pytest.raises(artifact.ArtifactError, match="safe evidence text"):
        artifact.write(tmp_path, "test", decision,
                       {"intent": [], "obligations": [], "observations": [], "reads": [], "required_samples": 3}, {})
    assert not list(tmp_path.iterdir())


def test_finding_and_summary_bound_diagnostics():

    # The claim reads the summary alone, so the one failed read gives its diagnostic.
    item = Obligation("a" * 16, "ios-01", "bgp.session.established", "10.100.0.2",
                      {"remote_as": 65002}, 3, cell=bgp.CELL, category=bgp.CATEGORY.name,
                      reads=(bgp_read().read,))
    observation = record({}, count=0, error="failure " * 200)
    decision = decide_observations([item], [observation], [])
    assert len(decision.findings[0].detail) == evidence_text.MAX_MESSAGE
    assert len(decision.summary.split("; scope: ", 1)[0]) == evidence_text.MAX_MESSAGE
    assert len(decision.summary) <= 1024
    assert decision.summary.startswith("OBSERVATION_FAILED:")


def test_empty_diagnostic_is_explicit():
    assert evidence_text.sanitize_message(" \n\t") == "[empty diagnostic]"


def test_long_problem_summary_is_bounded():
    result = decide_observations([], [], [("CHECK_MODE_ONLY", "task " * 200)])
    assert len(result.problems[0][1]) == evidence_text.MAX_MESSAGE
    assert len(result.summary.split("; scope: ", 1)[0]) == evidence_text.MAX_MESSAGE
    assert len(result.summary) <= 1024
    assert result.summary.startswith("CHECK_MODE_ONLY:")
