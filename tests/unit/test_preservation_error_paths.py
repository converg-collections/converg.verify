"""Only completed rounds contribute preservation facts and copied timing."""
from copy import deepcopy
from dataclasses import replace
from types import SimpleNamespace

import pytest
from ansible_collections.converg.verify.plugins.plugin_utils import (
    deciding,
    observing,
    planning,
)
from ansible_collections.converg.verify.plugins.plugin_utils.bindings import ios_bgp
from ansible_collections.converg.verify.plugins.plugin_utils.categories import bgp
from ansible_collections.converg.verify.plugins.plugin_utils.packs import ios
from ansible_collections.converg.verify.plugins.plugin_utils.records import ReadInstance
from read_fixtures import bgp_read, substitute_parse, timing
from sealed_plans import ios_neighbor, sealed
from test_fact_index import value
from test_observing import Clock
from test_preservation import observation


@pytest.mark.parametrize("failure", ["read", "deadline", "normalizer"])
@pytest.mark.parametrize("completed", [0, 1], ids=["first-round", "later-round"])
def test_error_path_preservation_uses_last_completed_round(monkeypatch, failure, completed):
    read = bgp_read()
    extra_declaration = replace(ios_bgp.BINDING.reads[0], read_id="bgp.extra", command="show extra")
    extra = ReadInstance.create(read.device, read.platform, "bgp.extra", read.cell, {}, "show extra")
    clock, calls = Clock(), []
    clock.seconds = 10
    fail_at = 2 * (completed + 1)

    def reader(command, timeout):
        calls.append(command)
        clock.sleep(1)
        if len(calls) == fail_at:
            if failure == "read":
                raise RuntimeError("connection reset")
            if failure == "deadline":
                clock.sleep(10)
        return ""

    def normalize(*args):
        if len(calls) == fail_at and failure == "normalizer":
            raise ValueError("bad device output")
        normalized = value()
        neighbor = observation("Idle", 5).to_dict()["rounds"][0]["value"]["neighbors"]["10.100.0.3"]
        peers = ("10.100.0.3", "10.100.0.4") if len(calls) <= 2 else ("10.100.0.5",)
        normalized["neighbors"].update({peer: deepcopy(neighbor) for peer in peers})
        return normalized

    policy = planning.SamplingPolicy(initial_delay=0, interval=1, deadline=10)
    substitute_parse(monkeypatch, ios.PLATFORM.platform, normalize,
                          reads=(*ios_bgp.BINDING.reads, extra_declaration))
    # Sealed after the parser is substituted, so every claim reads the summary. Derivation does
    # not cover reads, so the session claim also takes the extra read.
    intents = [ios_neighbor()]
    items = [replace(claim, reads=(read.read, extra.read)) if claim.kind == bgp.SESSION_ESTABLISHED else claim
             for claim in sealed(intents, policy.required_samples)]
    (item,) = [claim for claim in items if claim.kind == bgp.SESSION_ESTABLISHED]
    pack = SimpleNamespace(name="converg.verify.ios", version="0.1.0", platform=ios.PLATFORM.platform)
    observed, count = observing.observe_device("ios-01", pack, [claim.to_dict() for claim in items], reader,
        reads=[read, extra], policy=policy, started_at=10, now=clock.now, sleep=clock.sleep,
        utcnow=lambda: "2026-09-23T00:00:00Z")
    assert count == completed and len(calls) == fail_at
    assert [len(obs.rounds) for obs in observed] == [completed, completed]
    expected_error = {"read": "read failed: RuntimeError: connection reset",
                      "deadline": observing.DEADLINE_EXPIRED,
                      "normalizer": "pack failed: ValueError: bad device output"}[failure]
    assert all(obs.error == expected_error for obs in observed)
    plan = planning.Plan(run_id="errors", observation_started_at=10, devices=["ios-01"],
                         reads=[read, extra], obligations=items, intents=intents, packs={"ios-01": ios.PLATFORM.platform},
                         sampling_policy=policy, preservation={"enabled": True,
                         "started_monotonic": 5, "excluded": {"ios-01": ["10.100.0.2"]}})
    result = deciding.reconcile({**plan.to_dict(), "digest": plan.digest()}, [{
        "device": "ios-01", "plan_digest": plan.digest(), "observations": [obs.to_dict() for obs in observed]}])
    assert result.codes == ["CONVERGENCE_TIMEOUT" if failure == "deadline" else "OBSERVATION_FAILED"]
    report = result.preservation
    assert report["counts"] == {"healthy_at_read": 0, "preserved": 0, "reestablished": 0, "refuted": 0,
                                "unknown": 2 if completed else 1}
    assert [finding["peer"] for finding in report["findings"]] == (
        ["10.100.0.3", "10.100.0.4"] if completed else [None])
    usable = completed and failure == "deadline"
    assert report["cells"] == ([{"device": "ios-01", **item.cell.to_dict(),
                                 "population": "present_at_read"}] if usable else [])
    for finding in report["findings"]:
        assert finding["status"] == "UNKNOWN" and finding["in_scope"] is False
        assert finding["exclusion_reason"] == ("no_certified_age_witness" if usable else "unread_cell")
        assert finding["detail"] == (
            "No certified age witness covers this session; preservation is unknown." if usable else
            "The final read failed; preservation has no usable observation." if completed else
            "No complete read cell is available; preservation is unknown.")
        assert finding["evidence"]["read_timing"] == (timing(10, 11) if completed else {})
