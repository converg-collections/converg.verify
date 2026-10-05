import pytest
from ansible_collections.converg.verify.plugins.plugin_utils import (
    artifact,
    bindings,
    observing,
    planning,
)
from ansible_collections.converg.verify.plugins.plugin_utils.packs.ios import PACK
from ansible_collections.converg.verify.plugins.plugin_utils.records import Observation
from ansible_collections.converg.verify.plugins.plugin_utils.timing import valid_read_timing
from read_fixtures import bgp_read, record
from test_observing import PLAN_OBLIGATIONS, Clock, ios_text


def test_read_brackets_use_monotonic_time_and_preserve_utc():
    clock = Clock()
    utc = iter(["2026-09-19T01:00:00Z", "2026-09-19T00:59:59Z"])

    def reader(*args):
        clock.sleep(2)
        return ios_text("ios_bgp_summary_established.txt")

    records, _ = observing.observe_device(
        "ios-01", PACK, [{**PLAN_OBLIGATIONS[0], "required_samples": 1}], reader,
        reads=[bgp_read()], policy=planning.SamplingPolicy(initial_delay=0, required_samples=1),
        now=clock.now, sleep=clock.sleep, utcnow=lambda: next(utc),
    )
    timing = records[0].rounds[-1].timing
    assert timing == {
        "read_started_at": "2026-09-19T01:00:00Z",
        "read_ended_at": "2026-09-19T00:59:59Z",
        "read_started_monotonic": 0, "read_ended_monotonic": 2,
    }
    assert len(records[0].rounds) == 1
    assert Observation(**records[0].to_dict()) == records[0]
    with pytest.raises(TypeError):
        timing["read_ended_monotonic"] = 2
    # UTC can move backwards. Interval arithmetic uses only monotonic time.
    assert valid_read_timing(timing)
    artifact._validate_observation(records[0].to_dict(), 0, {("ios-01", bgp_read().read): bindings.declared_read("cisco.ios.ios", "bgp.summary")})


@pytest.mark.parametrize("key,value", [
    ("read_started_monotonic", 3), ("read_ended_monotonic", float("nan")),
    ("read_ended_monotonic", float("inf")), ("read_ended_monotonic", True), ("read_started_monotonic", -1),
    ("read_started_at", "not UTC"), ("read_started_at", "2026-09-19T01:00:00"), ("read_ended_at", "invalidZ"),
])
def test_invalid_timing_is_rejected(key, value):
    timing = {
        "read_started_at": "2026-09-19T01:00:00Z",
        "read_ended_at": "2026-09-19T01:00:02Z",
        "read_started_monotonic": 0, "read_ended_monotonic": 2,
    }
    timing[key] = value
    assert not valid_read_timing(timing)
    observed = record({"local_as": None, "neighbors": {}}, bracket=timing, count=1)
    with pytest.raises(artifact.ArtifactError, match="timing"):
        artifact._validate_observation(observed.to_dict(), 0, {("ios-01", bgp_read().read): bindings.declared_read("cisco.ios.ios", "bgp.summary")})


def test_timing_cannot_be_missing_from_retained_samples():
    observed = record({"local_as": None, "neighbors": {}}, bracket={}, count=1)
    with pytest.raises(artifact.ArtifactError, match="timing"):
        artifact._validate_observation(observed.to_dict(), 0, {("ios-01", bgp_read().read): bindings.declared_read("cisco.ios.ios", "bgp.summary")})


def test_retained_sample_brackets_are_validated():
    clock = Clock()
    records, _ = observing.observe_device(
        "ios-01", PACK, [{**PLAN_OBLIGATIONS[0], "required_samples": 1}], lambda *args: ios_text("ios_bgp_summary_established.txt"),
        reads=[bgp_read()], policy=planning.SamplingPolicy(initial_delay=0, required_samples=1),
        now=clock.now, sleep=clock.sleep,
    )
    data = records[0].to_dict()
    data["rounds"][0]["timing"]["read_ended_monotonic"] = "not a clock"
    with pytest.raises(artifact.ArtifactError, match="timing"):
        artifact._validate_observation(data, 0, {("ios-01", bgp_read().read): bindings.declared_read("cisco.ios.ios", "bgp.summary")})


def test_read_brackets_reject_extra_fields():
    assert not valid_read_timing({
        "read_started_at": "2026-09-19T01:00:00Z", "read_ended_at": "2026-09-19T01:00:01Z",
        "read_started_monotonic": 0, "read_ended_monotonic": 1,
        "secret": "password",
    })
