from __future__ import annotations

from pathlib import Path

import pytest
from ansible_collections.converg.verify.plugins.plugin_utils import (
    bindings,
    packs,
    verdict,
)
from ansible_collections.converg.verify.plugins.plugin_utils.categories import bgp
from assertion_fixtures import bgp_intent
from read_fixtures import (
    bgp_read,
    decide_observations,
    detail_read,
    detail_record,
    detail_value,
    record,
)

FIXTURES = Path(__file__).parent / "fixtures"


def established_obligations():
    from dataclasses import replace
    derived = bgp.omega(
        [
            bgp_intent(
                device="ios-01",
                peer="10.100.0.2",
                local_as=65001,
                remote_as=65002,
                present=True,
                cell=bgp.CELL,
            )
        ]
    )

    # An IOS session claim also seals its neighbor's detail read, as planning seals it.
    return [replace(item, reads=(bgp_read().read, *own_detail(item)), required_samples=(
        3 if item.kind in bgp.CATEGORY.temporal_kinds else None)) for item in derived]


def own_detail(item):
    return (detail_read(item.device, item.peer).read,) if "graceful_timer" in item.expected else ()


def normalized_value(fixture: str = "ios_bgp_summary_established.txt"):
    pack = packs.for_platform("cisco.ios.ios")
    raw = (FIXTURES / fixture).read_text(encoding="utf-8")
    value = bindings.normalize(pack.platform, "bgp.summary", raw)
    for neighbor in value["neighbors"].values():
        neighbor.pop("age", None)
    return value


def observations_for(items, *, value=None, samples=3):
    if not items:
        return []
    observed = normalized_value() if value is None else value
    # Each detail read a claim seals answers with the complete no-timer record, with the remote AS the
    # summary shows, so the detail agrees with the summary and these tests judge the summary alone.
    details = [detail_record(item.peer, device=item.device, count=max(1, samples), remote_as=(
        observed.get("neighbors", {}).get(item.peer, {}).get("remote_as") or 65002))
        for item in items if own_detail(item) and own_detail(item)[0] in item.reads]
    return [record(observed, count=max(1, samples), device=items[0].device), *details]


def session_obligation():
    return next(
        item for item in established_obligations() if item.kind == bgp.SESSION_ESTABLISHED
    )


def test_all_obligations_met_is_a_pass_using_a_normalized_device_fixture():
    items = established_obligations()

    result = decide_observations(items, observations_for(items), problems=[])

    assert result.status == "PASS"
    assert result.codes == []
    assert all(finding.status == "met" for finding in result.findings)


def test_a_missing_observation_is_a_fail():
    items = established_obligations()

    result = decide_observations(items, [], problems=[])

    assert result.status == "FAIL"
    assert "OBSERVATION_FAILED" in result.codes


@pytest.mark.parametrize("samples", [1, 2])
def test_too_few_healthy_samples_cannot_pass(samples):
    item = session_obligation()

    result = decide_observations([item], observations_for([item], samples=samples), problems=[])

    assert result.status == "FAIL"
    assert result.codes == ["CONVERGENCE_TIMEOUT"]


def test_a_point_in_time_obligation_does_not_require_multiple_samples():
    item = next(
        item for item in established_obligations() if item.kind == bgp.PROCESS_PRESENT
    )

    result = decide_observations([item], observations_for([item], samples=0), problems=[])

    assert result.status == "PASS"


def test_an_idle_session_is_a_convergence_timeout():
    item = session_obligation()
    idle = normalized_value("ios_bgp_summary_idle.txt")

    result = decide_observations([item], observations_for([item], value=idle), problems=[])

    assert result.codes == ["CONVERGENCE_TIMEOUT"]


def test_check_mode_precedes_a_session_timeout():
    item = session_obligation()
    idle = normalized_value("ios_bgp_summary_idle.txt")

    result = decide_observations(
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

    result = decide_observations([item], observations_for([item], value=wrong), problems=[])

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

    result = decide_observations([item], observations_for([item], value=wrong_and_idle), problems=[])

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
    from dataclasses import replace
    items[0] = replace(items[0], reads=("f" * 16,))
    observations = observations_for(items[1:], value=wrong_and_idle)
    problems = [
        ("CONVERGENCE_TIMEOUT", "deadline expired"),
        ("PLATFORM_UNSUPPORTED", "no pack"),
        ("INTENT_CONFLICT", "conflicting intent"),
        ("NO_VERIFIABLE_INTENT", "nothing applied"),
        ("AUTOMATION_FAILED", "task failed"),
        ("CAPTURE_MISSING", "callback absent"),
        ("INTEGRITY_FAILED", "capture cannot be trusted"),
    ]

    result = decide_observations(items, observations, problems)

    assert result.codes == [
        "INTEGRITY_FAILED",
        "CAPTURE_MISSING",
        "AUTOMATION_FAILED",
        "NO_VERIFIABLE_INTENT",
        "INTENT_CONFLICT",
        "PLATFORM_UNSUPPORTED",
        "OBSERVATION_FAILED",
        "STATE_MISMATCH",
        "CONVERGENCE_TIMEOUT",
    ]
    assert result.summary.startswith("INTEGRITY_FAILED:")


def test_a_check_mode_only_run_cannot_pass():
    result = decide_observations(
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

    result = decide_observations(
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

    result = decide_observations(
        items,
        observations_for(items),
        problems=[("TOTALLY_MADE_UP", "x")],
    )

    assert result.status == "FAIL"
    assert result.codes == ["INTEGRITY_FAILED"]
    assert result.problems == [
        (
            "INTEGRITY_FAILED",
            "unrecognized failure code (type str): x",
        )
    ]
    assert result.summary.split("; scope: ", 1)[0] == (
        "INTEGRITY_FAILED: unrecognized failure code (type str): x"
    )


def test_an_unexpected_internal_failure_returns_fail_instead_of_raising(monkeypatch):
    def explode(*args, **kwargs):
        raise RuntimeError("unexpected evaluator failure")

    monkeypatch.setattr(verdict, "_evaluate", explode)

    result = decide_observations(established_obligations(), [], problems=[])

    assert result.status == "FAIL"
    assert result.codes == ["INTEGRITY_FAILED"]
    assert "internal verdict failure" in result.summary


def test_no_obligations_and_no_problems_cannot_pass():
    result = decide_observations([], [], problems=[])

    assert result.status == "FAIL"
    assert result.codes == ["NO_VERIFIABLE_INTENT"]


def test_every_obligation_must_have_its_referenced_read():
    from dataclasses import replace
    items = established_obligations()[:3]
    items[-1] = replace(items[-1], reads=("f" * 16,))
    result = decide_observations(items, observations_for(items), problems=[])
    assert result.status == "FAIL"
    assert result.codes == ["OBSERVATION_FAILED"]


def test_an_observation_error_cannot_pass():
    item = established_obligations()[0]
    observation = record(normalized_value(), error="the read failed", count=0)
    result = decide_observations([item], [observation], problems=[])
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
    result = decide_observations([item], observations_for([item], value=value), [])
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
    result = decide_observations([item], observations_for([item], value=value), [])
    assert result.codes == ["INTEGRITY_FAILED"]
    assert "invalid state" in result.findings[0].detail
    assert "invalid state (type str)" in result.findings[0].detail
    assert state not in result.findings[0].detail


def test_forged_streak_is_recomputed_from_full_sample_predicates():
    from copy import deepcopy
    from dataclasses import replace

    from ansible_collections.converg.verify.plugins.plugin_utils.records import Acquisition
    from read_fixtures import timing
    item = session_obligation()
    good = normalized_value()
    wrong = deepcopy(good)
    wrong["neighbors"][item.peer]["remote_as"] = 65999
    summary, detail = observations_for([item])
    observation = replace(summary, rounds=tuple(
        Acquisition(n, value, timing()) for n, value in enumerate([wrong, wrong, good])))
    # The neighbor detail of each round shows the same remote AS as that round's summary.
    detail = replace(detail, rounds=tuple(Acquisition(n, detail_value(item.peer, remote_as), timing())
                                          for n, remote_as in enumerate([65999, 65999, 65002])))
    result = decide_observations([item], [observation, detail], [])
    assert result.status == "FAIL"
    assert result.codes == ["CONVERGENCE_TIMEOUT"]
    assert "prove 1" in result.summary
