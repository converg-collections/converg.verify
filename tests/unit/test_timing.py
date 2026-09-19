import pytest
from ansible_collections.converg.verify.plugins.plugin_utils import artifact, observing, planning
from ansible_collections.converg.verify.plugins.plugin_utils.packs.ios import PACK
from ansible_collections.converg.verify.plugins.plugin_utils.records import Observation
from ansible_collections.converg.verify.plugins.plugin_utils.timing import valid_read_timing
from test_observing import PLAN_OBLIGATIONS, Clock, ios_text


def test_read_brackets_use_monotonic_time_and_preserve_utc():
    clock = Clock()
    utc = iter(["2026-09-19T01:00:00Z", "2026-09-19T00:59:59Z"])

    def reader(*args):
        clock.sleep(2)
        return ios_text("ios_bgp_summary_established.txt")

    records, _ = observing.observe_device(
        "ios-01", PACK, PLAN_OBLIGATIONS, reader,
        policy=planning.SamplingPolicy(initial_delay=0, required_samples=1),
        now=clock.now, sleep=clock.sleep, utcnow=lambda: next(utc),
    )
    timing = records[0].read_timing
    assert timing == {
        "read_started_at": "2026-09-19T01:00:00Z",
        "read_ended_at": "2026-09-19T00:59:59Z",
        "read_started_monotonic": 0, "read_ended_monotonic": 2,
        "device_time": None,
    }
    assert records[0].sample_timings == (timing,)
    assert Observation(**records[0].to_dict()) == records[0]
    with pytest.raises(TypeError):
        timing["device_time"] = 2
    # UTC can move backwards. Interval arithmetic uses only monotonic time.
    assert valid_read_timing(timing)
    artifact._validate_observation({**records[0].to_dict(), "obligation_id": "a" * 16}, 0)


@pytest.mark.parametrize("key,value", [
    ("read_started_monotonic", 3), ("read_ended_monotonic", float("nan")),
    ("read_ended_monotonic", float("inf")), ("read_ended_monotonic", True), ("device_time", -1),
    ("read_started_at", "not UTC"), ("read_started_at", "2026-09-19T01:00:00"), ("read_ended_at", "invalidZ"),
])
def test_invalid_timing_is_rejected(key, value):
    timing = {
        "read_started_at": "2026-09-19T01:00:00Z",
        "read_ended_at": "2026-09-19T01:00:02Z",
        "read_started_monotonic": 0, "read_ended_monotonic": 2, "device_time": None,
    }
    timing[key] = value
    assert not valid_read_timing(timing)
    record = Observation("a" * 16, "ios-01", PACK.name, PACK.version,
                         error="read failed", read_timing=timing)
    with pytest.raises(artifact.ArtifactError, match="read_timing"):
        artifact._validate_observation(record.to_dict(), 0)


def test_timing_cannot_be_missing_from_retained_samples():
    record = Observation("a" * 16, "ios-01", PACK.name, PACK.version,
                         sample_values=[{"local_as": None, "neighbors": {}}], read_timing={
                             "read_started_at": "2026-09-19T01:00:00Z",
                             "read_ended_at": "2026-09-19T01:00:02Z",
                             "read_started_monotonic": 0, "read_ended_monotonic": 2,
                             "device_time": None,
                         })
    with pytest.raises(artifact.ArtifactError, match="sample_timings"):
        artifact._validate_observation(record.to_dict(), 0)


def test_retained_sample_brackets_are_validated():
    clock = Clock()
    records, _ = observing.observe_device(
        "ios-01", PACK, PLAN_OBLIGATIONS, lambda *args: ios_text("ios_bgp_summary_established.txt"),
        policy=planning.SamplingPolicy(initial_delay=0, required_samples=1),
        now=clock.now, sleep=clock.sleep,
    )
    data = {**records[0].to_dict(), "obligation_id": "a" * 16}
    data["sample_timings"][0]["device_time"] = "not a clock"
    with pytest.raises(artifact.ArtifactError, match="sample_timings"):
        artifact._validate_observation(data, 0)


def test_read_brackets_reject_extra_fields():
    assert not valid_read_timing({
        "read_started_at": "2026-09-19T01:00:00Z", "read_ended_at": "2026-09-19T01:00:01Z",
        "read_started_monotonic": 0, "read_ended_monotonic": 1, "device_time": None,
        "secret": "password",
    })
