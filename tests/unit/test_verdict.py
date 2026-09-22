from __future__ import annotations

from pathlib import Path

import pytest
from ansible_collections.converg.verify.plugins.plugin_utils import (
    packs,
    verdict,
)
from ansible_collections.converg.verify.plugins.plugin_utils.categories import bgp
from ansible_collections.converg.verify.plugins.plugin_utils.records import (
    NeighborIntent,
    Observation,
)

FIXTURES = Path(__file__).parent / "fixtures"


def established_obligations():
    return bgp.omega(
        [
            NeighborIntent(
                device="ios-01",
                peer="10.100.0.2",
                local_as=65001,
                remote_as=65002,
                present=True,
                cell=bgp.CELL,
            )
        ]
    )


def normalized_value(fixture: str = "ios_bgp_summary_established.txt"):
    pack = packs.for_platform("cisco.ios.ios")
    raw = (FIXTURES / fixture).read_text(encoding="utf-8")
    return pack.normalize("bgp_summary", raw)


def observations_for(items, *, value=None, samples=3):
    observed = normalized_value() if value is None else value
    return [
        Observation(
            obligation_id=item.obligation_id,
            device=item.device,
            pack="converg.verify.ios",
            pack_version="0.1.0",
            value=observed,
            samples=samples,
            sample_values=[observed] * (samples if isinstance(samples, int) else 0),
        )
        for item in items
    ]


def session_obligation():
    return next(
        item for item in established_obligations() if item.kind == bgp.SESSION_ESTABLISHED
    )


def test_all_obligations_met_is_a_pass_using_a_normalized_device_fixture():
    items = established_obligations()

    result = verdict.decide(items, observations_for(items), problems=[])

    assert result.status == "PASS"
    assert result.codes == []
    assert all(finding.status == "met" for finding in result.findings)


def test_a_missing_observation_is_a_fail():
    items = established_obligations()

    result = verdict.decide(items, [], problems=[])

    assert result.status == "FAIL"
    assert "OBSERVATION_FAILED" in result.codes


@pytest.mark.parametrize("samples", [1, 2])
def test_too_few_healthy_samples_cannot_pass(samples):
    item = session_obligation()

    result = verdict.decide([item], observations_for([item], samples=samples), problems=[])

    assert result.status == "FAIL"
    assert result.codes == ["CONVERGENCE_TIMEOUT"]


def test_a_none_sample_count_cannot_pass():
    item = session_obligation()

    result = verdict.decide([item], observations_for([item], samples=None), problems=[])

    assert result.status == "FAIL"
    assert result.codes == ["CONVERGENCE_TIMEOUT"]


def test_an_omitted_sample_count_cannot_pass():
    item = session_obligation()
    observation = Observation(
        obligation_id=item.obligation_id,
        device=item.device,
        pack="converg.verify.ios",
        pack_version="0.1.0",
        value=normalized_value(),
    )

    result = verdict.decide([item], [observation], problems=[])

    assert result.status == "FAIL"
    assert result.codes == ["CONVERGENCE_TIMEOUT"]


def test_a_point_in_time_obligation_does_not_require_multiple_samples():
    item = next(
        item for item in established_obligations() if item.kind == bgp.PROCESS_PRESENT
    )

    result = verdict.decide([item], observations_for([item], samples=0), problems=[])

    assert result.status == "PASS"


def test_an_idle_session_is_a_convergence_timeout():
    item = session_obligation()
    idle = normalized_value("ios_bgp_summary_idle.txt")

    result = verdict.decide([item], observations_for([item], value=idle), problems=[])

    assert result.codes == ["CONVERGENCE_TIMEOUT"]


def test_check_mode_precedes_a_session_timeout():
    item = session_obligation()
    idle = normalized_value("ios_bgp_summary_idle.txt")

    result = verdict.decide(
        [item],
        observations_for([item], value=idle),
        problems=[("CHECK_MODE_ONLY", "the configuration was only previewed")],
    )

    assert result.codes == ["CHECK_MODE_ONLY", "CONVERGENCE_TIMEOUT"]
    assert result.summary.split("; scope: ", 1)[0] == "CHECK_MODE_ONLY: the configuration was only previewed"


def test_an_established_session_with_the_wrong_remote_as_is_a_state_mismatch():
    item = session_obligation()
    wrong = {
        "local_as": 65001,
        "neighbors": {
            "10.100.0.2": {
                "state": "Established",
                "remote_as": 65999,
                "prefixes": 0,
            }
        },
    }

    result = verdict.decide([item], observations_for([item], value=wrong), problems=[])

    assert result.codes == ["STATE_MISMATCH", "CONVERGENCE_TIMEOUT"]


def test_an_idle_session_with_the_wrong_remote_as_has_both_failures():
    item = session_obligation()
    wrong_and_idle = {
        "local_as": 65001,
        "neighbors": {
            "10.100.0.2": {
                "state": "Idle",
                "remote_as": 65999,
                "prefixes": None,
            }
        },
    }

    result = verdict.decide([item], observations_for([item], value=wrong_and_idle), problems=[])

    assert result.codes == ["STATE_MISMATCH", "CONVERGENCE_TIMEOUT"]


def test_every_failure_code_is_retained_in_design_order_and_summary_leads_with_first():
    items = established_obligations()
    wrong_and_idle = {
        "local_as": 65001,
        "neighbors": {
            "10.100.0.2": {
                "state": "Idle",
                "remote_as": 65999,
                "prefixes": None,
            }
        },
    }
    observations = observations_for(items[1:], value=wrong_and_idle)
    problems = [
        ("CONVERGENCE_TIMEOUT", "deadline expired"),
        ("PLATFORM_UNSUPPORTED", "no pack"),
        ("INTENT_CONFLICT", "conflicting intent"),
        ("NO_VERIFIABLE_INTENT", "nothing applied"),
        ("TASK_UNSUPPORTED", "unknown task"),
        ("AUTOMATION_FAILED", "task failed"),
        ("CAPTURE_MISSING", "callback absent"),
        ("INTEGRITY_FAILED", "capture cannot be trusted"),
    ]

    result = verdict.decide(items, observations, problems)

    assert result.codes == [
        "INTEGRITY_FAILED",
        "CAPTURE_MISSING",
        "AUTOMATION_FAILED",
        "TASK_UNSUPPORTED",
        "NO_VERIFIABLE_INTENT",
        "INTENT_CONFLICT",
        "PLATFORM_UNSUPPORTED",
        "OBSERVATION_FAILED",
        "STATE_MISMATCH",
        "CONVERGENCE_TIMEOUT",
    ]
    assert result.summary.startswith("INTEGRITY_FAILED:")


def test_two_observations_for_one_obligation_fail_integrity():
    items = established_obligations()
    observed = observations_for(items)

    result = verdict.decide(items, [*observed, observed[0]], problems=[])

    assert result.status == "FAIL"
    assert "INTEGRITY_FAILED" in result.codes


def test_a_stray_observation_fails_integrity():
    items = established_obligations()
    observed = observations_for(items)
    stray = Observation(
        obligation_id="not-from-this-plan",
        device="ios-01",
        pack="converg.verify.ios",
        pack_version="0.1.0",
        value=normalized_value(),
        samples=3,
    )

    result = verdict.decide(items, [*observed, stray], problems=[])

    assert result.status == "FAIL"
    assert "INTEGRITY_FAILED" in result.codes
    assert any("not-from-this-plan" in detail and "does not belong to this plan" in detail
               for code, detail in result.problems if code == "INTEGRITY_FAILED")


def test_an_observation_for_the_wrong_device_fails_integrity():
    items = established_obligations()
    observed = observations_for(items)
    altered = Observation(
        obligation_id=observed[0].obligation_id,
        device="eos-99",
        pack=observed[0].pack,
        pack_version=observed[0].pack_version,
        value=observed[0].to_dict()["value"],
        samples=observed[0].samples,
    )

    result = verdict.decide(items, [altered, *observed[1:]], problems=[])

    assert result.status == "FAIL"
    assert "INTEGRITY_FAILED" in result.codes


def test_a_check_mode_only_run_cannot_pass():
    result = verdict.decide(
        [],
        [],
        problems=[
            (
                "NO_VERIFIABLE_INTENT",
                "the configuration task ran in check mode and only previewed a change",
            )
        ],
    )

    assert result.status == "FAIL"
    assert result.codes == ["NO_VERIFIABLE_INTENT"]
    assert "check mode" in result.summary


def test_a_capture_failure_marker_is_an_integrity_failure():
    items = established_obligations()

    result = verdict.decide(
        items,
        observations_for(items),
        problems=[
            (
                "INTEGRITY_FAILED",
                "capture failure marker says a task could not be recorded",
            )
        ],
    )

    assert result.status == "FAIL"
    assert result.codes == ["INTEGRITY_FAILED"]


def test_an_unrecognized_problem_code_becomes_an_integrity_failure():
    items = established_obligations()

    result = verdict.decide(
        items,
        observations_for(items),
        problems=[("TOTALLY_MADE_UP", "x")],
    )

    assert result.status == "FAIL"
    assert result.codes == ["INTEGRITY_FAILED"]
    assert result.problems == [
        (
            "INTEGRITY_FAILED",
            "unrecognized failure code 'TOTALLY_MADE_UP': x",
        )
    ]
    assert result.summary.split("; scope: ", 1)[0] == (
        "INTEGRITY_FAILED: unrecognized failure code 'TOTALLY_MADE_UP': x"
    )


def test_an_unexpected_internal_failure_returns_fail_instead_of_raising(monkeypatch):
    def explode(*args, **kwargs):
        raise RuntimeError("unexpected evaluator failure")

    monkeypatch.setattr(verdict, "_evaluate", explode)

    result = verdict.decide(established_obligations(), [], problems=[])

    assert result.status == "FAIL"
    assert result.codes == ["INTEGRITY_FAILED"]
    assert "internal verdict failure" in result.summary


def test_no_obligations_and_no_problems_cannot_pass():
    result = verdict.decide([], [], problems=[])

    assert result.status == "FAIL"
    assert result.codes == ["NO_VERIFIABLE_INTENT"]


def test_every_obligation_must_have_an_observation_even_when_the_others_are_met():
    items = established_obligations()[:3]

    result = verdict.decide(items, observations_for(items[:2]), problems=[])

    assert result.status == "FAIL"
    assert result.codes == ["OBSERVATION_FAILED"]


def test_an_observation_error_cannot_pass():
    item = established_obligations()[0]
    observation = Observation(
        obligation_id=item.obligation_id,
        device=item.device,
        pack="converg.verify.ios",
        pack_version="0.1.0",
        error="the read failed",
    )

    result = verdict.decide([item], [observation], problems=[])

    assert result.status == "FAIL"
    assert result.codes == ["OBSERVATION_FAILED"]


@pytest.mark.parametrize("kind,detail", [
    ("bgp.unknown", "no evaluation rule"),
    ("bgp.neighbor.absent", "cannot prove that a neighbor configuration is absent"),
])
def test_unanswerable_obligation_kinds_fail_integrity(kind, detail):
    from dataclasses import replace

    item = replace(session_obligation(), kind=kind, required_samples=None, expected={})
    value = {"local_as": 65001, "neighbors": {}}
    result = verdict.decide([item], observations_for([item], value=value), [])
    assert result.status == "FAIL"
    assert result.codes == ["INTEGRITY_FAILED"]
    assert result.findings[0].status == "failed"
    assert detail in result.findings[0].detail


@pytest.mark.parametrize("state", ["Active", "Connect", "OpenSent", "OpenConfirm", "Admin", "NoNeg"])
def test_non_normalized_state_is_integrity_failure(state):
    item = next(item for item in established_obligations()
                if item.kind == bgp.NEIGHBOR_CONFIGURED)
    value = normalized_value()
    value["neighbors"][item.peer].update(state=state, prefixes=None)
    result = verdict.decide([item], observations_for([item], value=value), [])
    assert result.codes == ["INTEGRITY_FAILED"]
    assert "invalid state" in result.findings[0].detail
    assert state in result.findings[0].detail


@pytest.mark.parametrize("field", ["pack", "pack_version"])
@pytest.mark.parametrize("missing", ["", " "])
def test_missing_pack_identity_is_an_explicit_integrity_failure(field, missing):
    item = session_obligation()
    observation = Observation(**{**observations_for([item])[0].to_dict(), field: missing})
    result = verdict.decide([item], [observation], [])
    assert result.codes[0] == "INTEGRITY_FAILED"
    assert any(item.obligation_id in detail and "no pack identity or version" in detail
               for code, detail in result.problems if code == "INTEGRITY_FAILED")


def test_forged_streak_is_recomputed_from_full_sample_predicates():
    item = session_obligation()
    good = normalized_value()
    from copy import deepcopy
    wrong = deepcopy(good)
    wrong["neighbors"][item.peer]["remote_as"] = 65999
    observation = Observation(**{**observations_for([item])[0].to_dict(),
        "sample_values": [wrong, wrong, good], "samples": 3})
    result = verdict.decide([item], [observation], [])
    assert result.status == "FAIL"
    assert result.codes == ["CONVERGENCE_TIMEOUT"]
    assert "prove 1" in result.summary


@pytest.mark.parametrize("history", [[], None])
def test_count_without_sample_values_cannot_pass(history):
    item = session_obligation()
    observation = Observation(**{**observations_for([item])[0].to_dict(), "sample_values": history})
    result = verdict.decide([item], [observation], [])
    assert result.status == "FAIL"
    assert ("valid sample values sequence" if history is None else "prove 0") in result.summary


def test_final_value_must_match_retained_history():
    item = session_obligation()
    value = normalized_value("ios_bgp_summary_idle.txt")
    observation = Observation(**{**observations_for([item])[0].to_dict(), "value": value})
    result = verdict.decide([item], [observation], [])
    assert result.codes[0] == "INTEGRITY_FAILED"
    assert "last sample value" in result.summary
